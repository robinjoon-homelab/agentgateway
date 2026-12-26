use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::BodyExt;

use super::log::RequestLog;
use super::trc::TraceParent;
use crate::http::Request;
use crate::types::agent::Target;

const LIMIT: usize = 8192;
const PATTERNS: &[(&[u8], &str)] = &[
	(b"../", "path_traversal"),
	(b"%2e%2e%2f", "path_traversal"),
	(b"<script", "xss"),
	(b"%3cscript", "xss"),
	(b"${jndi:", "log4shell"),
	(b"169.254.169.254", "metadata_access"),
];

#[derive(Default)]
struct Scanner {
	matched: [usize; PATTERNS.len()],
	remaining: usize,
}

impl Scanner {
	// Keep match positions across frames without retaining request bytes.
	fn scan(&mut self, bytes: &[u8], signal: &AtomicUsize) {
		if self.remaining == 0 || signal.load(Ordering::Relaxed) != 0 {
			return;
		}
		for &byte in bytes.iter().take(self.remaining) {
			self.remaining -= 1;
			for (i, &(pattern, _)) in PATTERNS.iter().enumerate() {
				let n = &mut self.matched[i];
				let byte = byte.to_ascii_lowercase();
				if pattern[*n] == byte {
					*n += 1;
					if *n == pattern.len() {
						signal.store(i + 1, Ordering::Relaxed);
						return;
					}
				} else {
					*n = usize::from(pattern[0] == byte);
				}
			}
		}
	}
}

#[derive(Debug, Default)]
struct Counts {
	bytes: AtomicU64,
	signal: AtomicUsize,
}

#[derive(Debug)]
pub(crate) struct Access {
	pub(crate) parent: Option<TraceParent>,
	counts: Arc<Counts>,
	pub(crate) destination: Option<IpAddr>,
}

pub(crate) fn parent(req: &Request) -> Option<TraceParent> {
	let headers = req.headers().get_all("traceparent");
	let mut values = headers.iter();
	let value = values.next()?.to_str().ok()?;
	if values.next().is_some() || value.len() != 55 || !value.starts_with("00-")
		|| !value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
	{
		return None;
	}
	TraceParent::try_from(value).ok()
}

pub(crate) fn strip_context(req: &mut Request) {
	for key in ["traceparent", "tracestate", "baggage"] {
		req.headers_mut().remove(key);
	}
}

impl Access {
	pub(crate) fn start(req: &mut Request) -> Self {
		let parent = parent(req);
		let counts = Arc::new(Counts::default());
		let mut scanner = Scanner { remaining: LIMIT, ..Default::default() };
		if let Some(path) = req.uri().path_and_query() {
			scanner.scan(path.as_str().as_bytes(), &counts.signal);
		}
		scanner.remaining = LIMIT;
		for (name, value) in req.headers() {
			if scanner.remaining == 0 || counts.signal.load(Ordering::Relaxed) != 0 {
				break;
			}
			scanner.matched.fill(0);
			scanner.scan(name.as_str().as_bytes(), &counts.signal);
			scanner.matched.fill(0);
			scanner.scan(value.as_bytes(), &counts.signal);
		}
		// Observe the original stream once, before buffering, rewriting or replay.
		let observed = counts.clone();
		let mut scanner = Scanner { remaining: LIMIT, ..Default::default() };
		let body = std::mem::take(req.body_mut());
		*req.body_mut() = body.dangerous_wrap_stream_preserving_content(|raw| {
			agent_http::RawBody::new(raw.map_frame(move |frame| {
				if let Some(data) = frame.data_ref() {
					observed.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
					scanner.scan(data, &observed.signal);
				}
				frame
			}))
		});
		Self { parent, counts, destination: None }
	}

	pub(super) fn record(&self, log: &RequestLog, duration: Duration) -> serde_json::Value {
		let (trace, span, parent) = match &self.parent {
			Some(p) => {
				let mut child = p.new_span();
				while child.span_id == 0 || child.span_id == p.span_id {
					child = p.new_span();
				}
				(p.trace_id(), child.span_id(), p.span_id())
			},
			None => Default::default(),
		};
		let mut destination = self.destination;
		let host = match &log.endpoint {
			Some(Target::Address(addr)) => {
				destination.get_or_insert(addr.ip());
				addr.ip().to_string()
			},
			Some(Target::Hostname(name, _)) => name.to_string(),
			_ => log.host.clone().unwrap_or_default(),
		};
		let host = host.trim_matches(['[', ']']);
		let host = if host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b)) {
			host
		} else {
			""
		};
		let signal = self.counts.signal.load(Ordering::Relaxed);
		serde_json::json!({
			"kind": "access",
			"SourceIP": log.tcp_info.peer_addr.ip().to_canonical(),
			"RequestHost": host,
			"DestinationIP": destination.map(|ip| ip.to_canonical().to_string()).unwrap_or_default(),
			"RequestMethod": log.method.as_ref().map(|m| super::metrics::http_method_label(m).to_string()).unwrap_or_default(),
			"DownstreamStatus": log.status.map(|s| s.as_u16()).unwrap_or_default(),
			"DurationMs": duration.as_millis() as u64,
			"RequestContentSize": self.counts.bytes.load(Ordering::Relaxed),
			"DownstreamContentSize": log.response_bytes,
			"Signal": if signal == 0 { "" } else { PATTERNS[signal - 1].1 },
			"TraceId": trace,
			"SpanId": span,
			"ParentSpanId": parent,
			"StartedAt": log.start.as_datetime().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
		})
	}

	pub(crate) fn emit(&self, log: &RequestLog, duration: Duration) {
		let line = self.record(log, duration).to_string();
		let _ = writeln!(std::io::stdout().lock(), "{line}");
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn dynamic_ca_scanner_limits_and_frames() {
		let signal = AtomicUsize::new(0);
		let mut scanner = Scanner { remaining: LIMIT, ..Default::default() };
		scanner.scan(&[b'a'; LIMIT - 3], &signal);
		scanner.scan(b"<script", &signal);
		assert_eq!(signal.load(Ordering::Relaxed), 0);
		let mut scanner = Scanner { remaining: LIMIT, ..Default::default() };
		scanner.scan(b"%2e%2", &signal);
		scanner.scan(b"E%2F", &signal);
		assert_eq!(signal.load(Ordering::Relaxed), 2);
	}
}
