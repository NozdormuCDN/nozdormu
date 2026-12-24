//! Pure-safe-Rust PROXY Protocol v1 (text) and v2 (binary) parser and outbound v2 encoder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::error::L4Error;

/// 12-byte binary signature identifying PROXY Protocol v2.
pub const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

const MAX_V1_LEN: usize = 107;
const MAX_V2_PAYLOAD_LEN: usize = 512;

/// Parsed client and destination addresses recovered from a PROXY Protocol header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeaderInfo {
    /// Original client socket address.
    pub client_addr: SocketAddr,
    /// Original proxy-side destination socket address.
    pub local_addr: SocketAddr,
    /// Protocol version parsed (`1` or `2`).
    pub version: u8,
}

/// Reads and parses an inbound PROXY Protocol v1 or v2 header from `stream`.
///
/// The caller MUST validate the raw TCP peer against `trusted_proxy_cidrs` before honoring the
/// returned addresses.
///
/// # Errors
///
/// Returns [`L4Error::ProxyProtocol`] for invalid/oversized headers, [`L4Error::Timeout`] if the
/// header does not complete within `timeout`, or [`L4Error::Io`] on stream read errors.
pub async fn parse_inbound_proxy_protocol<S>(
    stream: &mut S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    timeout: Duration,
) -> Result<ProxyHeaderInfo, L4Error>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(timeout, parse_inbound_inner(stream, peer_addr, local_addr))
        .await
        .map_err(|_| L4Error::Timeout)?
}

async fn parse_inbound_inner<S>(
    stream: &mut S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Result<ProxyHeaderInfo, L4Error>
where
    S: AsyncRead + Unpin,
{
    let mut prefix = [0u8; 6];
    stream.read_exact(&mut prefix).await?;

    if prefix == *b"PROXY " {
        return parse_v1_remainder(stream, peer_addr, local_addr).await;
    }
    if prefix == PROXY_V2_SIGNATURE[..6] {
        let mut rest_sig_and_meta = [0u8; 10];
        stream.read_exact(&mut rest_sig_and_meta).await?;
        if rest_sig_and_meta[..6] != PROXY_V2_SIGNATURE[6..] {
            return Err(L4Error::ProxyProtocol(
                "invalid PROXY v2 signature".to_owned(),
            ));
        }
        return parse_v2_body(stream, &rest_sig_and_meta[6..10], peer_addr, local_addr).await;
    }
    Err(L4Error::ProxyProtocol(
        "missing PROXY v1 or v2 prefix".to_owned(),
    ))
}

async fn parse_v1_remainder<S>(
    stream: &mut S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Result<ProxyHeaderInfo, L4Error>
where
    S: AsyncRead + Unpin,
{
    let mut line = Vec::with_capacity(MAX_V1_LEN);
    loop {
        if line.len() >= MAX_V1_LEN.saturating_sub(6) {
            return Err(L4Error::ProxyProtocol(
                "PROXY v1 line exceeds 107 bytes".to_owned(),
            ));
        }
        let mut byte = [0u8; 1];
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(L4Error::ProxyProtocol(
                "unexpected EOF inside PROXY v1 header".to_owned(),
            ));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            break;
        }
    }

    let text = std::str::from_utf8(&line)
        .map_err(|_| L4Error::ProxyProtocol("PROXY v1 header is not valid UTF-8".to_owned()))?;
    let parts: Vec<&str> = text.split(' ').collect();
    if parts.is_empty() {
        return Err(L4Error::ProxyProtocol("empty PROXY v1 header".to_owned()));
    }
    match parts[0] {
        "UNKNOWN" => Ok(ProxyHeaderInfo {
            client_addr: peer_addr,
            local_addr,
            version: 1,
        }),
        "TCP4" | "TCP6" if parts.len() == 5 => {
            let src_ip: IpAddr = parts[1].parse().map_err(|_| {
                L4Error::ProxyProtocol(format!("invalid v1 source IP `{}`", parts[1]))
            })?;
            let dst_ip: IpAddr = parts[2].parse().map_err(|_| {
                L4Error::ProxyProtocol(format!("invalid v1 dest IP `{}`", parts[2]))
            })?;
            let src_port: u16 = parts[3].parse().map_err(|_| {
                L4Error::ProxyProtocol(format!("invalid v1 source port `{}`", parts[3]))
            })?;
            let dst_port: u16 = parts[4].parse().map_err(|_| {
                L4Error::ProxyProtocol(format!("invalid v1 dest port `{}`", parts[4]))
            })?;
            let expected_v4 = parts[0] == "TCP4";
            if src_ip.is_ipv4() != expected_v4 || dst_ip.is_ipv4() != expected_v4 {
                return Err(L4Error::ProxyProtocol(
                    "PROXY v1 address family mismatch".to_owned(),
                ));
            }
            Ok(ProxyHeaderInfo {
                client_addr: SocketAddr::new(src_ip, src_port),
                local_addr: SocketAddr::new(dst_ip, dst_port),
                version: 1,
            })
        }
        other => Err(L4Error::ProxyProtocol(format!(
            "unsupported PROXY v1 proto `{other}`"
        ))),
    }
}

async fn parse_v2_body<S>(
    stream: &mut S,
    meta: &[u8],
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Result<ProxyHeaderInfo, L4Error>
where
    S: AsyncRead + Unpin,
{
    let ver_cmd = meta[0];
    let version = ver_cmd >> 4;
    let command = ver_cmd & 0x0F;
    if version != 2 {
        return Err(L4Error::ProxyProtocol(format!(
            "unsupported PROXY v2 version {version}"
        )));
    }
    let fam_proto = meta[1];
    let payload_len = usize::from(u16::from_be_bytes([meta[2], meta[3]]));
    if payload_len > MAX_V2_PAYLOAD_LEN {
        return Err(L4Error::ProxyProtocol(format!(
            "PROXY v2 payload length {payload_len} exceeds limit {MAX_V2_PAYLOAD_LEN}"
        )));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).await?;
    }

    match command {
        // LOCAL health-check / self-originated connection.
        0x00 => Ok(ProxyHeaderInfo {
            client_addr: peer_addr,
            local_addr,
            version: 2,
        }),
        // PROXY command.
        0x01 => {
            let family = fam_proto >> 4;
            match family {
                // AF_UNSPEC
                0x00 => Ok(ProxyHeaderInfo {
                    client_addr: peer_addr,
                    local_addr,
                    version: 2,
                }),
                // AF_INET
                0x01 => {
                    if payload.len() < 12 {
                        return Err(L4Error::ProxyProtocol(
                            "truncated PROXY v2 IPv4 addresses".to_owned(),
                        ));
                    }
                    let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                    let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
                    let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                    let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
                    Ok(ProxyHeaderInfo {
                        client_addr: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                        local_addr: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                        version: 2,
                    })
                }
                // AF_INET6
                0x02 => {
                    if payload.len() < 36 {
                        return Err(L4Error::ProxyProtocol(
                            "truncated PROXY v2 IPv6 addresses".to_owned(),
                        ));
                    }
                    let mut src_bytes = [0u8; 16];
                    let mut dst_bytes = [0u8; 16];
                    src_bytes.copy_from_slice(&payload[0..16]);
                    dst_bytes.copy_from_slice(&payload[16..32]);
                    let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                    let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
                    Ok(ProxyHeaderInfo {
                        client_addr: SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::from(src_bytes)),
                            src_port,
                        ),
                        local_addr: SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                            dst_port,
                        ),
                        version: 2,
                    })
                }
                other => Err(L4Error::ProxyProtocol(format!(
                    "unsupported PROXY v2 family {other}"
                ))),
            }
        }
        other => Err(L4Error::ProxyProtocol(format!(
            "unsupported PROXY v2 command {other}"
        ))),
    }
}

/// Encodes an outbound PROXY Protocol v2 binary header for a TCP connection.
#[must_use]
pub fn encode_proxy_protocol_v2(client_addr: SocketAddr, local_addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&PROXY_V2_SIGNATURE);
    out.push(0x21); // version 2, PROXY command
    match (client_addr, local_addr) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            out.push(0x11); // AF_INET | STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&src.ip().octets());
            out.extend_from_slice(&dst.ip().octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
        }
        (src, dst) => {
            let src_v6 = match src.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let dst_v6 = match dst.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            out.push(0x21); // AF_INET6 | STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&src_v6.octets());
            out.extend_from_slice(&dst_v6.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[tokio::test]
    async fn parses_v1_tcp4_tcp6_and_unknown() {
        let peer: SocketAddr = "10.0.0.1:1234".parse().expect("peer");
        let local: SocketAddr = "10.0.0.2:443".parse().expect("local");

        let mut c4 = Cursor::new(b"PROXY TCP4 203.0.113.7 198.51.100.2 54321 443\r\nhello");
        let h4 = parse_inbound_proxy_protocol(&mut c4, peer, local, Duration::from_secs(1))
            .await
            .expect("v1 tcp4");
        assert_eq!(h4.version, 1);
        assert_eq!(h4.client_addr, "203.0.113.7:54321".parse().expect("c"));
        assert_eq!(h4.local_addr, "198.51.100.2:443".parse().expect("l"));
        assert_eq!(
            &c4.get_ref()[usize::try_from(c4.position()).expect("pos")..],
            b"hello"
        );

        let mut c6 = Cursor::new(b"PROXY TCP6 2001:db8::1 2001:db8::2 1111 8443\r\n");
        let h6 = parse_inbound_proxy_protocol(&mut c6, peer, local, Duration::from_secs(1))
            .await
            .expect("v1 tcp6");
        assert_eq!(h6.client_addr, "[2001:db8::1]:1111".parse().expect("c6"));

        let mut cu = Cursor::new(b"PROXY UNKNOWN\r\n");
        let hu = parse_inbound_proxy_protocol(&mut cu, peer, local, Duration::from_secs(1))
            .await
            .expect("v1 unknown");
        assert_eq!(hu.client_addr, peer);
    }

    #[tokio::test]
    async fn roundtrips_v2_ipv4_ipv6_and_skips_tlvs() {
        let peer: SocketAddr = "127.0.0.1:9999".parse().expect("peer");
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local");

        let c_v4: SocketAddr = "203.0.113.42:34567".parse().expect("c4");
        let d_v4: SocketAddr = "198.51.100.9:443".parse().expect("d4");
        let mut encoded = encode_proxy_protocol_v2(c_v4, d_v4);
        // Append a dummy 4-byte TLV and update length.
        encoded.extend_from_slice(&[0xE0, 0x00, 0x01, 0x7F]);
        let new_len = 16u16.to_be_bytes();
        encoded[14] = new_len[0];
        encoded[15] = new_len[1];
        encoded.extend_from_slice(b"tail");

        let mut cur = Cursor::new(encoded);
        let parsed = parse_inbound_proxy_protocol(&mut cur, peer, local, Duration::from_secs(1))
            .await
            .expect("v2 tcp4 + tlv");
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.client_addr, c_v4);
        assert_eq!(parsed.local_addr, d_v4);
        assert_eq!(
            &cur.get_ref()[usize::try_from(cur.position()).expect("pos")..],
            b"tail"
        );

        let c_v6: SocketAddr = "[2001:db8::99]:2222".parse().expect("c6");
        let d_v6: SocketAddr = "[2001:db8::1]:443".parse().expect("d6");
        let mut cur6 = Cursor::new(encode_proxy_protocol_v2(c_v6, d_v6));
        let p6 = parse_inbound_proxy_protocol(&mut cur6, peer, local, Duration::from_secs(1))
            .await
            .expect("v2 tcp6");
        assert_eq!(p6.client_addr, c_v6);
        assert_eq!(p6.local_addr, d_v6);
    }

    #[tokio::test]
    async fn rejects_invalid_or_truncated_headers() {
        let peer: SocketAddr = "127.0.0.1:1".parse().expect("p");
        let local: SocketAddr = "127.0.0.1:2".parse().expect("l");
        let mut bad = Cursor::new(b"GET / HTTP/1.1\r\n");
        assert!(
            parse_inbound_proxy_protocol(&mut bad, peer, local, Duration::from_secs(1))
                .await
                .is_err()
        );
    }
}
