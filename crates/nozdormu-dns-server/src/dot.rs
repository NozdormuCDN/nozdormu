//! Post-quantum `DNS` over `TLS` (`DoT`, `853`) listener using `tokio-rustls` and `aws-lc-rs`.

use std::sync::Arc;
use std::time::Duration;

use nozdormu_dns_gslb::AuthoritativeEngine;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::drain::DrainTracker;
use crate::forward::UpstreamForwarder;
use crate::metrics::ServerMetrics;
use crate::stream::{StreamProtocol, serve_dns_stream};

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_dot_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    engine: Arc<AuthoritativeEngine>,
    forwarder: Option<Arc<UpstreamForwarder>>,
    metrics: Arc<ServerMetrics>,
    conn_limit: Arc<Semaphore>,
    idle_timeout: Duration,
    drain: Arc<DrainTracker>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((tcp_stream, peer_addr)) => {
                            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                debug!(%peer_addr, "DoT connection limit reached; dropping connection");
                                continue;
                            };
                            let _ = tcp_stream.set_nodelay(true);
                            let drain_guard = drain.enter();
                            let acceptor = acceptor.clone();
                            let engine = Arc::clone(&engine);
                            let forwarder = forwarder.clone();
                            let metrics = Arc::clone(&metrics);
                            let shutdown_rx = shutdown.clone();
                            tokio::spawn(async move {
                                let tls_stream = match tokio::time::timeout(
                                    idle_timeout,
                                    acceptor.accept(tcp_stream),
                                )
                                .await
                                {
                                    Ok(Ok(stream)) => stream,
                                    Ok(Err(err)) => {
                                        debug!(error = %err, %peer_addr, "DoT TLS handshake failed");
                                        return;
                                    }
                                    Err(_) => {
                                        debug!(%peer_addr, "DoT TLS handshake timed out");
                                        return;
                                    }
                                };
                                serve_dns_stream(
                                    tls_stream,
                                    peer_addr,
                                    engine,
                                    forwarder,
                                    metrics,
                                    StreamProtocol::Dot,
                                    idle_timeout,
                                    shutdown_rx,
                                    permit,
                                    drain_guard,
                                )
                                .await;
                            });
                        }
                        Err(err) => {
                            if *shutdown.borrow() {
                                break;
                            }
                            warn!(error = %err, "DoT accept error");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    })
}
