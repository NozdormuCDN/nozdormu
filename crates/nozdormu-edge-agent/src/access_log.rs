//! Bounded, lock-free/non-blocking Access Log writer (`File` or `stdout`, `JSON` or `CLF`) with
//! graceful drain flush.

use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{AccessLogConfig, AccessLogFormat, AccessLogSink};
use crate::error::AgentError;

/// Structured access log record emitted per completed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLogEntry {
    /// Request completion timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Matched site identifier (`"_unknown"` if unmatched).
    pub site_id: String,
    /// Downstream client IP address.
    pub client_ip: String,
    /// HTTP request method.
    pub method: String,
    /// Normalized request hostname.
    pub host: String,
    /// Request path and query string.
    pub path: String,
    /// Ingress HTTP protocol (`HTTP/1.1`, `HTTP/2`, `HTTP/3`).
    pub protocol: String,
    /// Final HTTP response status code.
    pub status: u16,
    /// Optional cache status (`HIT`, `MISS`, `STALE`, `EXPIRED`, `BYPASS`).
    pub cache_status: Option<String>,
    /// Estimated ingress payload bytes.
    pub bytes_in: u64,
    /// Estimated egress payload bytes.
    pub bytes_out: u64,
    /// Request duration in microseconds.
    pub duration_us: u64,
    /// Optional WAF action (`blocked` or `detected`).
    pub waf_action: Option<String>,
    /// Optional W3C Trace Context `trace-id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// Non-blocking bounded sender handle used on the request hot path.
#[derive(Debug, Clone)]
pub struct AccessLogWriter {
    tx: mpsc::Sender<AccessLogEntry>,
}

impl AccessLogWriter {
    /// Spawns a background batched access-log writer targeting `config.sink` (`File` or `Stdout`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if creating parent directories or opening the log file fails.
    pub fn spawn(config: &AccessLogConfig) -> Result<(Self, AccessLogHandle), AgentError> {
        match &config.sink {
            AccessLogSink::File(path) => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).map_err(|source| AgentError::IoPath {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                }
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|source| AgentError::IoPath {
                        path: path.clone(),
                        source,
                    })?;
                Ok(Self::spawn_with_writer(config, file, true))
            }
            AccessLogSink::Stdout => Ok(Self::spawn_with_writer(config, io::stdout(), false)),
        }
    }

    /// Spawns a background batched access-log writer targeting any caller-supplied [`Write`] sink
    /// (useful for `stdout`, pipes, and deterministic tests).
    #[must_use]
    pub fn spawn_with_writer<W>(
        config: &AccessLogConfig,
        sink: W,
        sync_on_shutdown: bool,
    ) -> (Self, AccessLogHandle)
    where
        W: Write + Send + 'static,
    {
        let (tx, mut rx) = mpsc::channel::<AccessLogEntry>(config.channel_capacity.max(1));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let flush_interval = config
            .flush_interval
            .max(std::time::Duration::from_millis(10));
        let batch_size = config.batch_size.max(1);
        let format = config.format;
        let _ = sync_on_shutdown;

        let task = tokio::spawn(async move {
            let mut writer = BufWriter::with_capacity(64 * 1024, sink);
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut batch = Vec::with_capacity(batch_size.min(256));

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_entry = rx.recv() => {
                        if let Some(first) = maybe_entry {
                            batch.push(first);
                            while batch.len() < batch_size {
                                match rx.try_recv() {
                                    Ok(entry) => batch.push(entry),
                                    Err(_) => break,
                                }
                            }
                            flush_batch(&mut writer, &mut batch, format);
                        } else {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if batch.is_empty() {
                            let _ = writer.flush();
                        } else {
                            flush_batch(&mut writer, &mut batch, format);
                        }
                    }
                }
            }

            // Drain all remaining buffered records cleanly on Graceful Drain.
            rx.close();
            while let Some(entry) = rx.recv().await {
                batch.push(entry);
                if batch.len() >= batch_size {
                    flush_batch(&mut writer, &mut batch, format);
                }
            }
            if !batch.is_empty() {
                flush_batch(&mut writer, &mut batch, format);
            }
            let _ = writer.flush();
        });

        (Self { tx }, AccessLogHandle { shutdown_tx, task })
    }

    /// Attempts to enqueue `entry` without ever blocking the request worker.
    ///
    /// Returns `true` if queued, or `false` if the bounded channel is full or closed.
    #[must_use]
    pub fn try_log(&self, entry: AccessLogEntry) -> bool {
        self.tx.try_send(entry).is_ok()
    }
}

/// Lifecycle handle for flushing and shutting down the background access log writer on Graceful Drain.
#[derive(Debug)]
pub struct AccessLogHandle {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl AccessLogHandle {
    /// Signals the background writer to drain all queued entries, flush buffers, and exit cleanly.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Err(err) = self.task.await {
            tracing::warn!(error = %err, "access log writer task terminated abnormally");
        }
    }
}

fn flush_batch<W: Write>(
    writer: &mut BufWriter<W>,
    batch: &mut Vec<AccessLogEntry>,
    format: AccessLogFormat,
) {
    for entry in batch.drain(..) {
        match format {
            AccessLogFormat::Json => {
                if let Ok(line) = serde_json::to_vec(&entry) {
                    let _ = writer.write_all(&line);
                    let _ = writer.write_all(b"\n");
                }
            }
            AccessLogFormat::Clf => {
                let trace_tag = entry.trace_id.as_deref().unwrap_or("-");
                let _ = writeln!(
                    writer,
                    "{} - - [{}] \"{} {} {}\" {} {} \"{}\" trace_id={trace_tag}",
                    entry.client_ip,
                    entry.timestamp_ms,
                    entry.method,
                    entry.path,
                    entry.protocol,
                    entry.status,
                    entry.bytes_out,
                    entry.host,
                );
            }
        }
    }
    let _ = writer.flush();
}

pub(crate) fn unix_now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}
