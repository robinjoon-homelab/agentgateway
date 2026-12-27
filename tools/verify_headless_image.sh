#!/usr/bin/env bash
# Verifies a headless image against the deployed gateway configuration before publication.
# Uses a disposable CA created here; no credentials are needed or read.
#
# Usage: tools/verify_headless_image.sh <image> <version> <git-revision> <harness-checkout>
set -euo pipefail

image="${1:?image is required}"
version="${2:?version is required}"
revision="${3:?git revision is required}"
resources="${4:?harness checkout is required}/infrastructure/central-egress"

work="$(mktemp -d)"
container=""
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm -f "$container" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "::error::$*" >&2
  exit 1
}

expect_equal() {
  [[ "$2" == "$3" ]] || fail "$1: expected '$3', got '$2'"
}

inspect() {
  docker image inspect --format "$1" "$image"
}

# Copies a literal block out of a Kubernetes manifest, so the check uses the real files.
extract_block() {
  python3 - "$1" "$2" "$3" <<'PY'
import sys

source, key, destination = sys.argv[1:]
lines = open(source, encoding="utf-8").read().splitlines()
header = f"  {key}: |"
if lines.count(header) != 1:
    raise SystemExit(f"expected one {key} block in {source}")
block = []
for line in lines[lines.index(header) + 1:]:
    if line and not line.startswith("    "):
        break
    block.append(line[4:])
open(destination, "w", encoding="utf-8").write("\n".join(block).rstrip("\n") + "\n")
PY
}

echo "Checking image metadata"
expect_equal "user" "$(inspect '{{.Config.User}}')" "65532:65532"
expect_equal "entrypoint" "$(inspect '{{json .Config.Entrypoint}}')" '["/app/agentgateway"]'
expect_equal "command" "$(inspect '{{json .Config.Cmd}}')" '["-f","/etc/agentgateway/config.yaml"]'
expect_equal "revision label" "$(inspect '{{index .Config.Labels "org.opencontainers.image.revision"}}')" "$revision"
expect_equal "version label" "$(inspect '{{index .Config.Labels "org.opencontainers.image.version"}}')" "$version"

build_info="$(docker run --rm "$image" --version)"
grep -qF "\"version\": \"$version\"" <<<"$build_info" || fail "binary version is not $version"
grep -qF "\"git_revision\": \"$revision\"" <<<"$build_info" || fail "binary revision is not $revision"

echo "Checking that the image has no CA trust store"
created="$(docker create "$image")"
docker export "$created" | tar -tf - >"$work/rootfs.txt"
docker rm "$created" >/dev/null
if grep -E '^(etc/ssl|etc/pki)(/|$)|\.(crt|pem)$' "$work/rootfs.txt"; then
  fail "the image contains certificate files"
fi

echo "Preparing the deployed configuration with a disposable CA"
mkdir -p "$work/config" "$work/dynamic-ca" "$work/upstream-ca"
extract_block "$resources/configmap.yaml" config.yaml "$work/config/config.yaml"
extract_block "$resources/upstream-ca-bundle.yaml" ca-bundle.pem "$work/upstream-ca/ca-bundle.pem"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/root.key" 2>/dev/null
openssl req -x509 -new -key "$work/root.key" -sha384 -days 2 \
  -subj "/CN=CI Inspection Root" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out "$work/root.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/dynamic-ca/issuer.key" 2>/dev/null
openssl req -new -key "$work/dynamic-ca/issuer.key" -subj "/CN=CI Inspection Issuer" -out "$work/issuer.csr"
cat >"$work/issuer.ext" <<'EXT'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EXT
openssl x509 -req -in "$work/issuer.csr" -CA "$work/root.crt" -CAkey "$work/root.key" -sha384 -days 2 \
  -extfile "$work/issuer.ext" -out "$work/dynamic-ca/issuer.crt" 2>/dev/null
chmod -R a+rX "$work/config" "$work/dynamic-ca" "$work/upstream-ca"
# The LLM providers read their vendor keys when the configuration is parsed. Dummy keys are
# enough because requests without a valid app key are rejected before a vendor is called.
mkdir -p "$work/llm-keys"
printf 'ci-dummy-openai-key' >"$work/llm-keys/openai"
printf 'ci-dummy-anthropic-key' >"$work/llm-keys/anthropic"
chmod -R a+rX "$work/llm-keys"

run_options=(
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --memory 1g --cpus 1
  -v "$work/config:/etc/agentgateway:ro"
  -v "$work/dynamic-ca:/var/run/secrets/egress-proxy/dynamic-ca:ro"
  -v "$work/upstream-ca:/etc/egress-proxy/upstream-ca:ro"
  -v "$work/llm-keys:/var/run/secrets/llm-keys:ro"
)

echo "Validating the configuration"
docker run --rm "${run_options[@]}" "$image" --validate-only -f /etc/agentgateway/config.yaml

echo "Starting the gateway under the Deployment's restrictions"
container="$(docker run -d "${run_options[@]}" -p 127.0.0.1::3128 -p 127.0.0.1::15021 "$image")"
proxy="http://$(docker port "$container" 3128/tcp | head -n 1)"
ready="http://$(docker port "$container" 15021/tcp | head -n 1)/healthz/ready"
for _ in $(seq 1 60); do
  if curl -fsS --max-time 2 -o /dev/null "$ready"; then
    break
  fi
  sleep 1
done
curl -fsS --max-time 2 -o /dev/null "$ready" || fail "the gateway did not become ready"
process_id="$(docker inspect --format '{{.State.Pid}}' "$container")"
expect_equal "process user" "$(ps -o uid= -p "$process_id" | tr -d ' ')" "65532"

status() {
  curl -sS --proxy "$proxy" --cacert "$work/root.crt" --max-time 30 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || true
}

marker="verify-query-marker-$$"
echo "Checking inspected connections, including an IP address without SNI"
for url in "https://pypi.org/simple/pip/?$marker" "https://1.1.1.1/?$marker"; do
  curl -sS --proxy "$proxy" --cacert "$work/root.crt" --max-time 30 -o /dev/null \
    -w '%{http_code}\n%{certs}' "$url" >"$work/peer.txt"
  read -r code <"$work/peer.txt"
  echo "$code ${url%%\?*}"
  [[ "$code" =~ ^[23][0-9][0-9]$ ]] || fail "$url should pass verification, got $code"
  # curl lists the leaf first, followed by the issuing CA.
  openssl x509 -in "$work/peer.txt" -noout -text >"$work/leaf.txt"
  grep -qF 'ASN1 OID: secp384r1' "$work/leaf.txt" || fail "$url did not present a P-384 leaf"
  grep -qF 'Signature Algorithm: ecdsa-with-SHA384' "$work/leaf.txt" \
    || fail "$url leaf signature was not ECDSA/SHA-384"
  issuer="$(openssl x509 -in "$work/peer.txt" -noout -issuer -nameopt RFC2253)"
  expect_equal "$url issuer" "$issuer" "issuer=CN=CI Inspection Issuer"
done

echo "Checking that bad upstream certificates and loopback are rejected"
for url in \
  https://wrong.host.badssl.com/ \
  https://expired.badssl.com/ \
  https://untrusted-root.badssl.com/ \
  https://dv-g3b-emudhra.we-have-a-problem.com/ \
  https://dv-g3b-aaa-emudhra.we-have-a-problem.com/ \
  https://127.0.0.1/; do
  code="$(status "$url")"
  echo "$code $url"
  expect_equal "$url" "$code" "503"
done

# llm.internal resolves nowhere: the CONNECT re-entry picks the LLM gateway by port 18443.
# The body tells the gateway's own rejection apart from a vendor's 401 for the dummy key.
echo "Checking that the LLM listener rejects missing and wrong app keys without calling a vendor"
llm_url="https://llm.internal:18443/v1/chat/completions"
for key in missing wrong; do
  headers=(-H "Content-Type: application/json")
  if [[ "$key" == wrong ]]; then
    headers+=(-H "Authorization: Bearer ci-wrong-key-$$")
  fi
  rm -f "$work/llm-body.txt"
  code="$(curl -sS --proxy "$proxy" --cacert "$work/root.crt" --max-time 30 -o "$work/llm-body.txt" \
    -w '%{http_code}' "${headers[@]}" --data '{"model":"fast","messages":[{"role":"user","content":"ping"}]}' \
    "$llm_url" || true)"
  body="$(cat "$work/llm-body.txt" 2>/dev/null || true)"
  echo "$code $llm_url ($key key): $body"
  expect_equal "$llm_url with a $key key" "$code" "401"
  expect_equal "$llm_url body with a $key key" "$body" "authentication failed"
done

echo "Checking the access log"
docker logs "$container" >"$work/gateway.log" 2>&1
grep -qF 'pypi.org' "$work/gateway.log" || fail "the access log recorded no requests"
if grep -qF "$marker" "$work/gateway.log"; then
  fail "the access log contains a decrypted query string"
fi
if grep -qF 'PRIVATE KEY' "$work/gateway.log"; then
  fail "the log contains private key material"
fi

python3 - "$work/gateway.log" <<'PY'
import json
import sys
from ipaddress import ip_address

seen = set()
with open(sys.argv[1], encoding="utf-8") as stream:
    for line in stream:
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("kind") != "access":
            continue
        host = event["RequestHost"]
        if host in ("pypi.org", "1.1.1.1") and 200 <= event["DownstreamStatus"] < 400:
            assert ip_address(event["SourceIP"])
            assert ip_address(event["DestinationIP"])
            assert event["RequestMethod"] == "GET"
            assert event["RequestContentSize"] == 0
            assert event["StartedAt"].endswith("Z")
            assert not any(event[key] for key in ("TraceId", "SpanId", "ParentSpanId"))
            if host == "pypi.org":
                assert event["DownstreamContentSize"] > 0
            else:
                assert event["DestinationIP"] == host
            seen.add(host)
assert len(seen) == 2, "Missing inspected access records"
PY

echo "Image verification passed"
