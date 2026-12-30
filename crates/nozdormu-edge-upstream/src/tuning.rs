//! Zero-`unsafe` TCP/HTTP2/UDP transport tuning helpers backed by `socket2`.

use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::TcpStream;

/// Default `TCP_NOTSENT_LOWAT` threshold (`32 KiB`) coupling user-space H2 writes to kernel cwnd.
pub const DEFAULT_TCP_NOTSENT_LOWAT_BYTES: u32 = 32 * 1024;
/// Default HTTP/2 initial stream flow-control window (`2 MiB`).
pub const DEFAULT_H2_INITIAL_STREAM_WINDOW_BYTES: u32 = 2 * 1024 * 1024;
/// Default HTTP/2 initial connection flow-control window (`8 MiB`).
pub const DEFAULT_H2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 8 * 1024 * 1024;
/// Minimum requested UDP socket buffer (`1 MiB`) for high-BDP QUIC/HTTP/3.
pub const MIN_UDP_SOCKET_BUF_BYTES: usize = 1024 * 1024;
/// Maximum requested UDP socket buffer (`16 MiB`) for high-BDP QUIC/HTTP/3.
pub const MAX_UDP_SOCKET_BUF_BYTES: usize = 16 * 1024 * 1024;

#[cfg(target_os = "linux")]
static WARNED_TCP_CONGESTION: AtomicBool = AtomicBool::new(false);

/// Per-connection TCP socket options applied after `accept()` or `connect()`.
#[derive(Debug, Clone)]
pub struct TcpTransportTuning {
    /// `TCP_NOTSENT_LOWAT` value in bytes (`0` disables setting the option).
    pub notsent_lowat_bytes: u32,
    /// Optional kernel `TCP_CONGESTION` algorithm name (e.g. `"sscp_prob"`, `"bbr"`).
    pub congestion: Option<Arc<str>>,
}

impl Default for TcpTransportTuning {
    fn default() -> Self {
        Self {
            notsent_lowat_bytes: DEFAULT_TCP_NOTSENT_LOWAT_BYTES,
            congestion: None,
        }
    }
}

/// HTTP/2 flow-control window settings for ingress servers and upstream clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2WindowTuning {
    /// Enable `hyper` dynamic BDP `adaptive_window`.
    pub adaptive_window: bool,
    /// Initial per-stream window size in bytes.
    pub initial_stream_window_bytes: u32,
    /// Initial connection-level window size in bytes.
    pub initial_connection_window_bytes: u32,
}

impl H2WindowTuning {
    /// Returns a valid RFC 9113 stream flow-control window (`0` maps to
    /// [`DEFAULT_H2_INITIAL_STREAM_WINDOW_BYTES`]; non-zero values clamp to `[65_535, 0x7FFF_FFFF]`).
    #[must_use]
    pub const fn effective_stream_window(&self) -> u32 {
        let v = if self.initial_stream_window_bytes == 0 {
            DEFAULT_H2_INITIAL_STREAM_WINDOW_BYTES
        } else {
            self.initial_stream_window_bytes
        };
        if v < 65_535 {
            65_535
        } else if v > 0x7FFF_FFFF {
            0x7FFF_FFFF
        } else {
            v
        }
    }

    /// Returns a valid RFC 9113 connection flow-control window (`0` maps to
    /// [`DEFAULT_H2_INITIAL_CONNECTION_WINDOW_BYTES`]; non-zero values clamp to
    /// `[65_535, 0x7FFF_FFFF]` and are never smaller than [`Self::effective_stream_window`]).
    #[must_use]
    pub const fn effective_connection_window(&self) -> u32 {
        let v = if self.initial_connection_window_bytes == 0 {
            DEFAULT_H2_INITIAL_CONNECTION_WINDOW_BYTES
        } else {
            self.initial_connection_window_bytes
        };
        let clamped = if v < 65_535 {
            65_535
        } else if v > 0x7FFF_FFFF {
            0x7FFF_FFFF
        } else {
            v
        };
        let stream_win = self.effective_stream_window();
        if clamped < stream_win {
            stream_win
        } else {
            clamped
        }
    }
}

impl Default for H2WindowTuning {
    fn default() -> Self {
        Self {
            adaptive_window: true,
            initial_stream_window_bytes: DEFAULT_H2_INITIAL_STREAM_WINDOW_BYTES,
            initial_connection_window_bytes: DEFAULT_H2_INITIAL_CONNECTION_WINDOW_BYTES,
        }
    }
}

/// Combined TCP socket + HTTP/2 window tuning applied on ingress listeners.
#[derive(Debug, Clone, Default)]
pub struct IngressTransportTuning {
    /// TCP socket options (`TCP_NODELAY`, `TCP_NOTSENT_LOWAT`, optional `TCP_CONGESTION`).
    pub tcp: TcpTransportTuning,
    /// HTTP/2 adaptive and initial window settings.
    pub h2: H2WindowTuning,
}

/// Enables `TCP_NODELAY` on a listening socket so accepted sockets inherit it on Linux,
/// returning `true` when per-accept `setsockopt(TCP_NODELAY)` can be safely skipped.
#[must_use]
pub fn enable_listener_nodelay(listener: &tokio::net::TcpListener) -> bool {
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(listener)
            .set_tcp_nodelay(true)
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = listener;
        false
    }
}

/// Applies `TCP_NODELAY`, optional `TCP_NOTSENT_LOWAT`, and Linux-gated optional `TCP_CONGESTION`
/// to `stream` without ever failing `accept()` or `connect()`.
pub fn apply_tcp_tuning(stream: &TcpStream, tuning: &TcpTransportTuning) {
    let _ = stream.set_nodelay(true);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let sock_ref = socket2::SockRef::from(stream);
        if tuning.notsent_lowat_bytes > 0
            && let Err(err) = sock_ref.set_tcp_notsent_lowat(tuning.notsent_lowat_bytes)
        {
            tracing::debug!(error = %err, lowat = tuning.notsent_lowat_bytes, "TCP_NOTSENT_LOWAT skipped");
        }
        #[cfg(target_os = "linux")]
        if let Some(ca) = &tuning.congestion
            && !ca.is_empty()
            && let Err(err) = sock_ref.set_tcp_congestion(ca.as_bytes())
            && !WARNED_TCP_CONGESTION.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                error = %err,
                algo = %ca,
                "failed to set TCP_CONGESTION; falling back to kernel default"
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = tuning;
}

/// Requests enlarged `SO_RCVBUF`/`SO_SNDBUF` on a `socket2` UDP socket bounded to `[1, 16] MiB`.
///
/// Failures (e.g. unprivileged container `rmem_max`) are logged at `debug` level and ignored.
pub fn tune_udp_socket_buffers(socket: &socket2::Socket, max_window_bytes: u64) {
    let target = usize::try_from(max_window_bytes)
        .unwrap_or(MAX_UDP_SOCKET_BUF_BYTES)
        .clamp(MIN_UDP_SOCKET_BUF_BYTES, MAX_UDP_SOCKET_BUF_BYTES);
    if let Err(err) = socket.set_recv_buffer_size(target) {
        tracing::debug!(error = %err, target_bytes = target, "UDP SO_RCVBUF tune skipped");
    }
    if let Err(err) = socket.set_send_buffer_size(target) {
        tracing::debug!(error = %err, target_bytes = target, "UDP SO_SNDBUF tune skipped");
    }
}
