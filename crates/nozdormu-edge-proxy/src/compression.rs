//! Pure-Rust Gzip (`flate2` `rust_backend`) and Brotli (`brotli`) response compression.

use std::io::Write as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use brotli::CompressorWriter;
use bytes::{Bytes, BytesMut};
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{
    CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderValue, VARY,
};
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_rules::{AcceptedEncodings, CanonicalEncoding};
use nozdormu_edge_upstream::{BoxBody, UpstreamError, empty_body, full_body};
use nozdormu_proto::CompressionConfig;

const BROTLI_BUF_SIZE: usize = 4096;
const BROTLI_LGWIN: u32 = 22;

/// Conditionally compresses `resp` using pure-Rust Gzip or Brotli according to `cfg` and the
/// client's negotiated `Accept-Encoding` preferences.
pub(crate) async fn maybe_compress_response(
    method: &Method,
    cfg: &CompressionConfig,
    accepted: AcceptedEncodings,
    resp: &mut Response<BoxBody>,
) {
    let target = accepted.negotiate_for_config(cfg);
    if target == CanonicalEncoding::Identity {
        return;
    }

    if !is_response_eligible(method, resp.status(), resp.headers(), cfg.min_bytes) {
        return;
    }

    let min_bytes = cfg.min_bytes;
    let level = cfg.level;
    let mut body = std::mem::replace(resp.body_mut(), empty_body());
    let mut prefix = BytesMut::with_capacity(min_bytes.clamp(256, 16 * 1024));

    // Buffer only up to `min_bytes` (or until EOF for small responses).
    while prefix.len() < min_bytes {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    prefix.extend_from_slice(data);
                }
            }
            Some(Err(err)) => {
                resp.headers_mut().remove(CONTENT_LENGTH);
                *resp.body_mut() = BoxBody::boxed(PrefixThenErrorBody {
                    prefix: (!prefix.is_empty()).then(|| prefix.freeze()),
                    err: Some(err),
                });
                return;
            }
            None => {
                // EOF reached before `min_bytes`: leave uncompressed!
                *resp.body_mut() = if prefix.is_empty() {
                    empty_body()
                } else {
                    full_body(prefix.freeze())
                };
                return;
            }
        }
    }

    // If the body already reached EOF (common for single-chunk `Full` / <= 1 MiB cache hits),
    // compress in one shot and set the exact `Content-Length`.
    if body.is_end_stream() {
        let compressed = compress_slice(&prefix, target, level);
        let len = compressed.len();
        apply_compression_headers(resp.headers_mut(), target, Some(len));
        *resp.body_mut() = full_body(compressed);
        return;
    }

    // Streaming body: update `Content-Encoding` + `Vary: Accept-Encoding` and strip stale
    // `Content-Length`, then stream compressed frames over a bounded channel.
    apply_compression_headers(resp.headers_mut(), target, None);
    let prefix_bytes = prefix.freeze();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, UpstreamError>>(8);

    tokio::spawn(async move {
        let mut compressor = StreamCompressor::new(target, level);
        if compressor.write_chunk(&prefix_bytes) {
            let out = compressor.take_pending();
            if !out.is_empty() && tx.send(Ok(Frame::data(out))).await.is_err() {
                return;
            }
        }

        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref()
                        && !data.is_empty()
                    {
                        if !compressor.write_chunk(data) {
                            return;
                        }
                        let out = compressor.take_pending();
                        if !out.is_empty() && tx.send(Ok(Frame::data(out))).await.is_err() {
                            return;
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            }
        }

        if let Some(trailer) = compressor.finish()
            && !trailer.is_empty()
        {
            let _ = tx.send(Ok(Frame::data(trailer))).await;
        }
    });

    *resp.body_mut() = BoxBody::boxed(CompressedStreamBody { rx });
}

fn is_response_eligible(
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
    min_bytes: usize,
) -> bool {
    if *method == Method::HEAD {
        return false;
    }
    if status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status == StatusCode::PARTIAL_CONTENT
    {
        return false;
    }

    if let Some(ce) = headers.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok())
        && !ce.trim().eq_ignore_ascii_case("identity")
    {
        return false;
    }

    if headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("no-transform"))
    {
        return false;
    }

    if !is_compressible_content_type(headers) {
        return false;
    }

    if let Some(cl) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && cl < u64::try_from(min_bytes).unwrap_or(u64::MAX)
    {
        return false;
    }

    true
}

fn is_compressible_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = raw
        .split(';')
        .next()
        .map_or("", str::trim)
        .to_ascii_lowercase();
    if mime.is_empty() || mime == "text/event-stream" {
        return false;
    }
    mime.starts_with("text/")
        || mime == "application/json"
        || mime.ends_with("+json")
        || mime == "application/javascript"
        || mime == "application/x-javascript"
        || mime == "application/ecmascript"
        || mime == "application/xml"
        || mime == "application/xhtml+xml"
        || mime == "application/rss+xml"
        || mime == "application/atom+xml"
        || mime.ends_with("+xml")
        || mime == "application/wasm"
        || mime == "application/x-www-form-urlencoded"
        || mime == "application/graphql"
}

fn apply_compression_headers(
    headers: &mut HeaderMap,
    encoding: CanonicalEncoding,
    exact_len: Option<usize>,
) {
    headers.insert(CONTENT_ENCODING, encoding.as_header_value());
    match exact_len {
        Some(len) => {
            if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
                headers.insert(CONTENT_LENGTH, val);
            } else {
                headers.remove(CONTENT_LENGTH);
            }
        }
        None => {
            headers.remove(CONTENT_LENGTH);
        }
    }
    ensure_vary_accept_encoding(headers);
}

fn ensure_vary_accept_encoding(headers: &mut HeaderMap) {
    let already_covered = headers
        .get_all(VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| {
            let t = tok.trim();
            t == "*" || t.eq_ignore_ascii_case("accept-encoding")
        });
    if already_covered {
        return;
    }

    let existing = headers
        .get(VARY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    match existing {
        Some(prev) => {
            if let Ok(val) = HeaderValue::from_str(&format!("{prev}, Accept-Encoding")) {
                headers.insert(VARY, val);
            }
        }
        None => {
            headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
    }
}

fn compress_slice(data: &[u8], encoding: CanonicalEncoding, level: u32) -> Bytes {
    match encoding {
        CanonicalEncoding::Gzip => {
            let lvl = level.clamp(1, 9);
            let mut enc = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::new(lvl));
            if enc.write_all(data).is_ok()
                && let Ok(out) = enc.finish()
            {
                return Bytes::from(out);
            }
            Bytes::copy_from_slice(data)
        }
        CanonicalEncoding::Br => {
            let quality = level.clamp(1, 11);
            let mut out = Vec::with_capacity(data.len() / 2);
            {
                let mut writer =
                    CompressorWriter::new(&mut out, BROTLI_BUF_SIZE, quality, BROTLI_LGWIN);
                if writer.write_all(data).is_err() || writer.flush().is_err() {
                    return Bytes::copy_from_slice(data);
                }
            }
            Bytes::from(out)
        }
        CanonicalEncoding::Identity => Bytes::copy_from_slice(data),
    }
}

enum StreamCompressor {
    Gzip(GzEncoder<Vec<u8>>),
    Brotli(Box<CompressorWriter<Vec<u8>>>),
}

impl StreamCompressor {
    fn new(encoding: CanonicalEncoding, level: u32) -> Self {
        match encoding {
            CanonicalEncoding::Gzip | CanonicalEncoding::Identity => {
                let lvl = level.clamp(1, 9);
                Self::Gzip(GzEncoder::new(Vec::new(), Compression::new(lvl)))
            }
            CanonicalEncoding::Br => {
                let quality = level.clamp(1, 11);
                Self::Brotli(Box::new(CompressorWriter::new(
                    Vec::new(),
                    BROTLI_BUF_SIZE,
                    quality,
                    BROTLI_LGWIN,
                )))
            }
        }
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> bool {
        match self {
            Self::Gzip(enc) => enc.write_all(chunk).is_ok() && enc.flush().is_ok(),
            Self::Brotli(enc) => enc.write_all(chunk).is_ok() && enc.flush().is_ok(),
        }
    }

    fn take_pending(&mut self) -> Bytes {
        let vec = match self {
            Self::Gzip(enc) => std::mem::take(enc.get_mut()),
            Self::Brotli(enc) => std::mem::take(enc.get_mut()),
        };
        Bytes::from(vec)
    }

    fn finish(self) -> Option<Bytes> {
        match self {
            Self::Gzip(enc) => enc.finish().ok().map(Bytes::from),
            Self::Brotli(enc) => Some(Bytes::from(enc.into_inner())),
        }
    }
}

struct PrefixThenErrorBody {
    prefix: Option<Bytes>,
    err: Option<UpstreamError>,
}

impl Body for PrefixThenErrorBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(bytes) = self.prefix.take()
            && !bytes.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        if let Some(err) = self.err.take() {
            return Poll::Ready(Some(Err(err)));
        }
        Poll::Ready(None)
    }
}

struct CompressedStreamBody {
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, UpstreamError>>,
}

impl Body for CompressedStreamBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use brotli::Decompressor;
    use flate2::read::GzDecoder;
    use nozdormu_edge_rules::parse_accept_encoding;

    use super::*;

    #[tokio::test]
    async fn compresses_gzip_and_brotli_and_skips_excluded_responses() {
        let payload = "hello nozdormu-edge compression test! ".repeat(64);
        let cfg = CompressionConfig {
            gzip: true,
            brotli: true,
            min_bytes: 128,
            level: 4,
        };

        // 1. Brotli preferred over gzip
        let mut req_hdrs = HeaderMap::new();
        req_hdrs.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
        let accepted_br = parse_accept_encoding(&req_hdrs);

        let mut resp_br = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, payload.len())
            .body(full_body(Bytes::from(payload.clone())))
            .unwrap();
        maybe_compress_response(&Method::GET, &cfg, accepted_br, &mut resp_br).await;
        assert_eq!(resp_br.headers().get(CONTENT_ENCODING).unwrap(), "br");
        assert_eq!(resp_br.headers().get(VARY).unwrap(), "Accept-Encoding");
        let br_bytes = resp_br.into_body().collect().await.unwrap().to_bytes();
        let mut dec = Decompressor::new(br_bytes.as_ref(), 4096);
        let mut out_br = String::new();
        dec.read_to_string(&mut out_br).unwrap();
        assert_eq!(out_br, payload);

        // 2. Gzip streaming body (unknown Content-Length -> removes stale Content-Length)
        let mut req_gz = HeaderMap::new();
        req_gz.insert("accept-encoding", HeaderValue::from_static("gzip"));
        let accepted_gz = parse_accept_encoding(&req_gz);

        let (tx_test, rx_test) = tokio::sync::mpsc::channel(4);
        tx_test
            .send(Ok(Frame::data(Bytes::from(payload[..200].to_owned()))))
            .await
            .unwrap();
        tx_test
            .send(Ok(Frame::data(Bytes::from(payload[200..].to_owned()))))
            .await
            .unwrap();
        drop(tx_test);
        let stream_body = BoxBody::boxed(CompressedStreamBody { rx: rx_test });
        let mut resp_gz = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, payload.len())
            .header(VARY, "Origin")
            .body(stream_body)
            .unwrap();
        maybe_compress_response(&Method::GET, &cfg, accepted_gz, &mut resp_gz).await;
        assert_eq!(resp_gz.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
        assert_eq!(
            resp_gz.headers().get(VARY).unwrap(),
            "Origin, Accept-Encoding"
        );
        assert!(resp_gz.headers().get(CONTENT_LENGTH).is_none());
        let gz_bytes = resp_gz.into_body().collect().await.unwrap().to_bytes();
        let mut gz_dec = GzDecoder::new(gz_bytes.as_ref());
        let mut out_gz = String::new();
        gz_dec.read_to_string(&mut out_gz).unwrap();
        assert_eq!(out_gz, payload);

        // 3. Skip 206 Partial Content, already encoded, and below min_bytes
        let mut resp_206 = Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .body(full_body(Bytes::from(payload.clone())))
            .unwrap();
        maybe_compress_response(&Method::GET, &cfg, accepted_br, &mut resp_206).await;
        assert!(resp_206.headers().get(CONTENT_ENCODING).is_none());

        let mut resp_small = Response::builder()
            .status(StatusCode::OK)
            .body(full_body(Bytes::from_static(b"tiny")))
            .unwrap();
        maybe_compress_response(&Method::GET, &cfg, accepted_br, &mut resp_small).await;
        assert!(resp_small.headers().get(CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn propagates_mid_prefix_read_error_instead_of_truncating() {
        let cfg = CompressionConfig {
            gzip: true,
            brotli: true,
            min_bytes: 1024,
            level: 4,
        };
        let mut req_hdrs = HeaderMap::new();
        req_hdrs.insert("accept-encoding", HeaderValue::from_static("gzip"));
        let accepted = parse_accept_encoding(&req_hdrs);

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(Frame::data(Bytes::from_static(b"partial-prefix"))))
            .await
            .unwrap();
        tx.send(Err(UpstreamError::Timeout)).await.unwrap();
        drop(tx);

        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, 2048)
            .body(BoxBody::boxed(CompressedStreamBody { rx }))
            .unwrap();
        maybe_compress_response(&Method::GET, &cfg, accepted, &mut resp).await;

        let mut out_body = resp.into_body();
        let first = out_body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap().as_ref(), b"partial-prefix");
        let second = out_body.frame().await.unwrap();
        assert!(matches!(second, Err(UpstreamError::Timeout)));
    }

    #[tokio::test]
    async fn skips_incompressible_and_missing_content_types() {
        let payload = "A".repeat(2048);
        let cfg = CompressionConfig {
            gzip: true,
            brotli: true,
            min_bytes: 128,
            level: 4,
        };
        let mut req_hdrs = HeaderMap::new();
        req_hdrs.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
        let accepted = parse_accept_encoding(&req_hdrs);

        for ct in [
            None,
            Some("application/octet-stream"),
            Some("image/png"),
            Some("text/event-stream"),
            Some("video/mp4"),
            Some("application/zip"),
        ] {
            let mut b = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, payload.len());
            if let Some(val) = ct {
                b = b.header(CONTENT_TYPE, val);
            }
            let mut resp = b.body(full_body(Bytes::from(payload.clone()))).unwrap();
            maybe_compress_response(&Method::GET, &cfg, accepted, &mut resp).await;
            assert!(
                resp.headers().get(CONTENT_ENCODING).is_none(),
                "expected no compression for Content-Type {ct:?}"
            );
        }

        for ct in ["application/json; charset=utf-8", "image/svg+xml"] {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, ct)
                .header(CONTENT_LENGTH, payload.len())
                .body(full_body(Bytes::from(payload.clone())))
                .unwrap();
            maybe_compress_response(&Method::GET, &cfg, accepted, &mut resp).await;
            assert_eq!(
                resp.headers().get(CONTENT_ENCODING).unwrap(),
                "br",
                "expected compression for Content-Type {ct}"
            );
        }
    }
}
