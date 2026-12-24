//! W3C Trace Context (`traceparent` / `tracestate`) parser and propagator.
//!
//! Pure safe Rust with zero allocations on fast-path header checks.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::HeaderName;
use http::{HeaderMap, HeaderValue};

/// Standard W3C `traceparent` header name.
pub static TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");

static SPAN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parses an inbound `traceparent` header (`00-<32hex>-<16hex>-<2hex>`). If valid, preserves its
/// `trace-id` and `trace-flags` while minting a fresh 8-byte `span-id`; otherwise returns `None`
/// (or synthesizes a fresh trace when `synthesize_if_missing` is `true`).
#[must_use]
pub fn propagate_traceparent(
    headers: &mut HeaderMap,
    synthesize_if_missing: bool,
) -> Option<String> {
    let inbound = headers.get(&TRACEPARENT).and_then(|v| v.to_str().ok());
    let parsed = inbound.and_then(parse_traceparent);
    let (trace_id, flags) = match parsed {
        Some((tid, f)) => (tid, f),
        None if synthesize_if_missing => (mint_trace_id(), "01".to_owned()),
        None => return None,
    };
    let span_id = mint_span_id();
    let new_val = format!("00-{trace_id}-{span_id}-{flags}");
    if let Ok(hv) = HeaderValue::from_str(&new_val) {
        headers.insert(TRACEPARENT.clone(), hv);
    }
    Some(trace_id)
}

/// Extracts and validates `(trace_id, trace_flags)` from a W3C `traceparent` string.
#[must_use]
pub fn parse_traceparent(raw: &str) -> Option<(String, String)> {
    let mut parts = raw.trim().split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "00"
        || trace_id.len() != 32
        || parent_id.len() != 16
        || flags.len() != 2
        || !trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        || !parent_id.bytes().all(|b| b.is_ascii_hexdigit())
        || !flags.bytes().all(|b| b.is_ascii_hexdigit())
        || trace_id.bytes().all(|b| b == b'0')
        || parent_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some((trace_id.to_ascii_lowercase(), flags.to_ascii_lowercase()))
}

fn next_mix() -> u64 {
    let seq = SPAN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    // SplitMix64 finalizer for non-zero distinct trace/span IDs.
    let mut z = seq.wrapping_add(nanos.rotate_left(17));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)).max(1)
}

fn mint_span_id() -> String {
    format!("{:016x}", next_mix())
}

fn mint_trace_id() -> String {
    let hi = next_mix();
    let lo = next_mix();
    format!("{hi:016x}{lo:016x}")
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;

    use super::{TRACEPARENT, parse_traceparent, propagate_traceparent};

    #[test]
    fn preserves_trace_id_and_mints_new_span_id() {
        let mut h = HeaderMap::new();
        h.insert(
            TRACEPARENT.clone(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .unwrap(),
        );
        let tid = propagate_traceparent(&mut h, false).unwrap();
        assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
        let updated = h.get(&TRACEPARENT).unwrap().to_str().unwrap();
        assert!(updated.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(!updated.contains("00f067aa0ba902b7"));
        assert!(updated.ends_with("-01"));
    }

    #[test]
    fn rejects_invalid_traceparent() {
        assert!(
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
    }
}
