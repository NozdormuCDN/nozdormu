#![no_main]

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use nozdormu_gateway_l4::{
    DEFAULT_CLIENT_HELLO_MAX_BYTES, encode_proxy_protocol_v2, parse_inbound_proxy_protocol,
    peek_client_hello,
};
use tokio::io::{AsyncRead, ReadBuf};

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
}

impl AsyncRead for ChunkedReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let end = self
            .pos
            .saturating_add(self.step)
            .min(self.pos.saturating_add(buf.remaining()))
            .min(self.data.len());
        buf.put_slice(&self.data[self.pos..end]);
        self.pos = end;
        Poll::Ready(Ok(()))
    }
}

static RT: std::sync::LazyLock<tokio::runtime::Runtime> = std::sync::LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio runtime")
});

fuzz_target!(|data: &[u8]| {
    let step = data.first().map_or(1, |b| usize::from(b % 17) + 1);
    let payload = if data.is_empty() { data } else { &data[1..] };
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);

    RT.block_on(async {
        // 1. PROXY Protocol v1/v2 fuzzing (one-shot vs chunked reads).
        let mut c_pp = Cursor::new(payload);
        let _ = parse_inbound_proxy_protocol(&mut c_pp, peer, local, Duration::from_secs(1)).await;

        let mut ch_pp = ChunkedReader {
            data: payload,
            pos: 0,
            step,
        };
        let _ = parse_inbound_proxy_protocol(&mut ch_pp, peer, local, Duration::from_secs(1)).await;

        // 2. Round-trip PROXY Protocol v2 encoder when enough bytes exist.
        if payload.len() >= 12 {
            let src = if payload[0] & 1 == 0 {
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4])),
                    u16::from_be_bytes([payload[5], payload[6]]),
                )
            } else if payload.len() >= 36 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&payload[1..17]);
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(a)),
                    u16::from_be_bytes([payload[17], payload[18]]),
                )
            } else {
                peer
            };
            let dst = local;
            let enc = encode_proxy_protocol_v2(src, dst);
            let mut cur = Cursor::new(enc);
            let parsed = parse_inbound_proxy_protocol(&mut cur, peer, local, Duration::from_secs(1))
                .await
                .expect("round-trip v2");
            assert_eq!(parsed.version, 2);
            assert_eq!(parsed.client_addr.ip().to_canonical(), src.ip().to_canonical());
            assert_eq!(parsed.client_addr.port(), src.port());
            assert_eq!(parsed.local_addr.ip().to_canonical(), dst.ip().to_canonical());
            assert_eq!(parsed.local_addr.port(), dst.port());
        }

        // 3. Differential self-equivalence on TLS ClientHello peeker.
        let mut c_tls = Cursor::new(payload);
        let r1 = peek_client_hello(
            &mut c_tls,
            DEFAULT_CLIENT_HELLO_MAX_BYTES,
            Duration::from_secs(1),
        )
        .await;

        let mut ch_tls = ChunkedReader {
            data: payload,
            pos: 0,
            step,
        };
        let r2 = peek_client_hello(
            &mut ch_tls,
            DEFAULT_CLIENT_HELLO_MAX_BYTES,
            Duration::from_secs(1),
        )
        .await;

        match (r1, r2) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.is_tls_handshake, b.is_tls_handshake);
                assert_eq!(a.sni, b.sni);
                assert_eq!(a.alpn, b.alpn);
                if a.is_tls_handshake {
                    assert_eq!(a.raw_bytes, b.raw_bytes);
                } else {
                    assert!(payload.starts_with(&a.raw_bytes));
                    assert!(payload.starts_with(&b.raw_bytes));
                }
            }
            (Err(_), Err(_)) => {}
            (a, b) => panic!("ClientHello peeker differential mismatch: {a:?} vs {b:?}"),
        }
    });
});
