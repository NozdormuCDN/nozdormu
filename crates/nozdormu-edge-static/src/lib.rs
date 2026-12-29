#![forbid(unsafe_code)]
//! Native static file serving for `nozdormu-edge`.
//!
//! Features:
//! - Strict path decoding, traversal rejection (`..`, `%2e%2e`, backslashes, overlong UTF-8,
//!   double-encoding, NUL bytes), and canonical root confinement against symlink escapes.
//! - Pre-compressed `.br` and `.gz` sidecar negotiation honoring `Accept-Encoding` quality values
//!   while preserving the original asset's `Content-Type`.
//! - On-demand 16-shard bounded cache with per-hit filesystem metadata revalidation so disk
//!   replacements (including same-size overwrites) are reflected immediately.
//! - `GET`/`HEAD` semantics and RFC 9110 §14.2 multi-range `range-bomb` protection.

mod cache;
mod error;
mod path;
mod server;

pub use error::StaticError;
pub use path::mime_for_path;
pub use server::{
    DEFAULT_MAX_CACHE_BYTES, DEFAULT_MAX_ENTRY_BYTES, StaticFileServer, StaticResponse,
    StaticServerConfig,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;
    use std::thread;
    use std::time::Duration;

    use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, RANGE, VARY};
    use http::{HeaderMap, HeaderValue, Method, StatusCode};

    use super::*;

    fn mk_server(dir: &std::path::Path, max_cache_bytes: usize) -> StaticFileServer {
        let mut cfg = StaticServerConfig::new(dir);
        cfg.strip_prefix = Some("/static".to_owned());
        cfg.max_cache_bytes = max_cache_bytes;
        cfg.max_entry_bytes = max_cache_bytes;
        StaticFileServer::new_checked(cfg).unwrap()
    }

    #[test]
    fn serves_precompressed_br_and_gz_preserving_content_type() {
        let tmp = tempfile::tempdir().unwrap();
        let css = tmp.path().join("app.css");
        fs::write(&css, b"body{color:black}").unwrap();
        fs::write(tmp.path().join("app.css.br"), b"BRDATA").unwrap();
        fs::write(tmp.path().join("app.css.gz"), b"GZDATA").unwrap();

        let srv = mk_server(tmp.path(), 1024 * 1024);

        // Prefers br over gzip
        let mut h = HeaderMap::new();
        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=1, gzip;q=0.8"),
        );
        let resp = srv.serve(&Method::GET, "/static/app.css", &h);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[CONTENT_TYPE], "text/css");
        assert_eq!(resp.headers()[CONTENT_ENCODING], "br");
        assert_eq!(resp.headers()[VARY], "Accept-Encoding");
        assert_eq!(resp.body().as_ref(), b"BRDATA");

        // Falls back to gzip when br not accepted
        let mut h_gz = HeaderMap::new();
        h_gz.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let resp_gz = srv.serve(&Method::GET, "/static/app.css", &h_gz);
        assert_eq!(resp_gz.status(), StatusCode::OK);
        assert_eq!(resp_gz.headers()[CONTENT_TYPE], "text/css");
        assert_eq!(resp_gz.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(resp_gz.body().as_ref(), b"GZDATA");

        // Serves gzip when br twin is absent
        fs::remove_file(tmp.path().join("app.css.br")).unwrap();
        let resp_fb = srv.serve(&Method::GET, "/static/app.css", &h);
        assert_eq!(resp_fb.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(resp_fb.body().as_ref(), b"GZDATA");

        // Identity when no Accept-Encoding
        let resp_id = srv.serve(&Method::GET, "/static/app.css", &HeaderMap::new());
        assert!(resp_id.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(resp_id.body().as_ref(), b"body{color:black}");
    }

    #[test]
    fn detects_same_length_disk_replacement_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a.txt");
        let br = tmp.path().join("a.txt.br");
        fs::write(&file, b"hello1").unwrap();
        fs::write(&br, b"brval1").unwrap();

        let srv = mk_server(tmp.path(), 1024 * 1024);
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("br"));

        let r1 = srv.serve(&Method::GET, "/static/a.txt", &h);
        assert_eq!(r1.body().as_ref(), b"brval1");
        let id1 = srv.serve(&Method::GET, "/static/a.txt", &HeaderMap::new());
        assert_eq!(id1.body().as_ref(), b"hello1");

        // Ensure mtime advances even on coarse filesystems, then atomically replace with equal size.
        thread::sleep(Duration::from_millis(15));
        let tmp_new = tmp.path().join("a.txt.new");
        fs::write(&tmp_new, b"hello2").unwrap();
        fs::rename(&tmp_new, &file).unwrap();

        let tmp_br = tmp.path().join("a.txt.br.new");
        fs::write(&tmp_br, b"brval2").unwrap();
        fs::rename(&tmp_br, &br).unwrap();

        let r2 = srv.serve(&Method::GET, "/static/a.txt", &h);
        assert_eq!(r2.body().as_ref(), b"brval2");
        let id2 = srv.serve(&Method::GET, "/static/a.txt", &HeaderMap::new());
        assert_eq!(id2.body().as_ref(), b"hello2");
    }

    #[test]
    fn blocks_path_traversal_and_symlink_escapes() {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"TOPSECRET").unwrap();

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("ok.txt"), b"OK").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, root.path().join("escape.txt")).unwrap();
        }

        let srv = mk_server(root.path(), 1024 * 1024);
        assert_eq!(
            srv.serve(&Method::GET, "/static/ok.txt", &HeaderMap::new())
                .status(),
            StatusCode::OK
        );

        for bad in [
            "/static/../secret.txt",
            "/static/%2e%2e/secret.txt",
            "/static/%2e%2e%2fsecret.txt",
            "/static/%252e%252e%252fsecret.txt",
            "/static/..%5csecret.txt",
            "/static/ok.txt%00.css",
            "/static/%c0%ae%c0%ae/etc/passwd",
            "/static/%c0%afetc/passwd",
            "/static/escape.txt",
            "/static2/ok.txt",
            "/etc/passwd",
        ] {
            let resp = srv.serve(&Method::GET, bad, &HeaderMap::new());
            assert!(
                matches!(
                    resp.status(),
                    StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ),
                "expected rejection for `{bad}`, got {}",
                resp.status()
            );
            assert_ne!(resp.body().as_ref(), b"TOPSECRET");
        }
    }

    #[test]
    fn enforces_bounded_cache_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..40 {
            let p = tmp.path().join(format!("f{i}.bin"));
            fs::write(p, vec![u8::try_from(i).unwrap(); 1024]).unwrap();
        }
        let budget = 16 * 1024;
        let srv = mk_server(tmp.path(), budget);
        assert_eq!(srv.cached_bytes(), 0);

        for i in 0..40 {
            let resp = srv.serve(
                &Method::GET,
                &format!("/static/f{i}.bin"),
                &HeaderMap::new(),
            );
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.body().len(), 1024);
            assert!(srv.cached_bytes() <= budget);
        }
    }

    #[test]
    fn handles_head_methods_and_multi_range_bomb() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("data.txt"), b"0123456789").unwrap();
        let srv = mk_server(tmp.path(), 1024 * 1024);

        let head = srv.serve(&Method::HEAD, "/static/data.txt", &HeaderMap::new());
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[http::header::CONTENT_LENGTH], "10");
        assert!(head.body().is_empty());

        let post = srv.serve(&Method::POST, "/static/data.txt", &HeaderMap::new());
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(post.headers()[http::header::ALLOW], "GET, HEAD");

        let mut single = HeaderMap::new();
        single.insert(RANGE, HeaderValue::from_static("bytes=2-5"));
        let r_ok = srv.serve(&Method::GET, "/static/data.txt", &single);
        assert_eq!(r_ok.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r_ok.body().as_ref(), b"2345");

        let mut bomb = HeaderMap::new();
        bomb.insert(RANGE, HeaderValue::from_static("bytes=0-0, 0-1, 0-2, 0-3"));
        let r_bomb = srv.serve(&Method::GET, "/static/data.txt", &bomb);
        assert_eq!(r_bomb.status(), StatusCode::OK);
        assert_eq!(r_bomb.body().as_ref(), b"0123456789");
    }

    #[test]
    fn fast_cache_revalidates_after_interval_and_respects_q_values() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("asset.js");
        fs::write(&file, b"v1-plain").unwrap();
        fs::write(tmp.path().join("asset.js.br"), b"v1-br").unwrap();
        fs::write(tmp.path().join("asset.js.gz"), b"v1-gz").unwrap();

        let mut cfg = StaticServerConfig::new(tmp.path());
        cfg.strip_prefix = Some("/static".to_owned());
        cfg.revalidate_interval_ms = 50;
        let srv = StaticFileServer::new_checked(cfg).unwrap();

        // Populate fast cache for identity, br-preferred, and gzip-preferred.
        let mut h_br = HeaderMap::new();
        h_br.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=1, gzip;q=0.5"),
        );
        let mut h_gz = HeaderMap::new();
        h_gz.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=1, br;q=0.5"),
        );

        assert_eq!(
            srv.serve(&Method::GET, "/static/asset.js", &HeaderMap::new())
                .body()
                .as_ref(),
            b"v1-plain"
        );
        assert_eq!(
            srv.serve(&Method::GET, "/static/asset.js", &h_br)
                .body()
                .as_ref(),
            b"v1-br"
        );
        assert_eq!(
            srv.serve(&Method::GET, "/static/asset.js", &h_gz)
                .body()
                .as_ref(),
            b"v1-gz"
        );

        // Replace files on disk while within TTL.
        let tmp_new = tmp.path().join("asset.js.new");
        fs::write(&tmp_new, b"v2-plain").unwrap();
        fs::rename(&tmp_new, &file).unwrap();

        // Traversal must always bypass fast cache.
        assert_ne!(
            srv.serve(&Method::GET, "/static/../asset.js", &HeaderMap::new())
                .status(),
            StatusCode::OK
        );

        // After TTL expires, disk replacement is picked up cleanly.
        thread::sleep(Duration::from_millis(70));
        assert_eq!(
            srv.serve(&Method::GET, "/static/asset.js", &HeaderMap::new())
                .body()
                .as_ref(),
            b"v2-plain"
        );
    }
}
