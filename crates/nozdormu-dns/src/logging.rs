//! Zero-dependency dynamic `tracing` subscriber supporting hot-reloadable `log_level`
//! and `log_format` (`"text"` or `"json"`).

use std::fmt;
use std::io::{self, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Global active log level filter (`0=ERROR, 1=WARN, 2=INFO, 3=DEBUG, 4=TRACE`).
static LOG_LEVEL: AtomicU8 = AtomicU8::new(2);
/// `true` when outputting structured JSON lines; `false` for concise text lines.
static LOG_JSON: AtomicBool = AtomicBool::new(false);
static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(1);

fn level_to_u8(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => 0,
        "warn" | "warning" => 1,
        "debug" => 3,
        "trace" => 4,
        _ => 2,
    }
}

fn event_level_rank(level: Level) -> u8 {
    match level {
        Level::ERROR => 0,
        Level::WARN => 1,
        Level::INFO => 2,
        Level::DEBUG => 3,
        Level::TRACE => 4,
    }
}

/// Initializes the global dynamic `tracing` subscriber once (idempotent).
pub fn init_dynamic_logger(level: &str, format: &str) {
    apply_logger_config(level, format);
    let _ = tracing::subscriber::set_global_default(DynamicLogger);
}

/// Updates the active log level and format (`"text"` or `"json"`) atomically without restart.
pub fn apply_logger_config(level: &str, format: &str) {
    let new_rank = level_to_u8(level);
    let prev = LOG_LEVEL.swap(new_rank, Ordering::Relaxed);
    let is_json = format.trim().eq_ignore_ascii_case("json");
    LOG_JSON.store(is_json, Ordering::Relaxed);
    if prev != new_rank {
        tracing::callsite::rebuild_interest_cache();
    }
}

/// Returns `true` if `log_format` is a valid format string (`"text"` or `"json"`).
#[must_use]
pub fn is_valid_log_format(format: &str) -> bool {
    let lower = format.trim().to_ascii_lowercase();
    lower == "text" || lower == "json"
}

#[derive(Debug)]
struct DynamicLogger;

impl Subscriber for DynamicLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        event_level_rank(*metadata.level()) <= LOG_LEVEL.load(Ordering::Relaxed)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let meta = event.metadata();
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let level_str = meta.level().as_str();

        if LOG_JSON.load(Ordering::Relaxed) {
            let mut visitor = JsonVisitor { fields: Map::new() };
            event.record(&mut visitor);
            visitor
                .fields
                .insert("ts_unix_ms".to_owned(), Value::from(ts_ms));
            visitor
                .fields
                .insert("level".to_owned(), Value::from(level_str));
            if let Ok(line) = serde_json::to_string(&Value::Object(visitor.fields)) {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{line}");
            }
        } else {
            let mut visitor = TextVisitor {
                message: String::new(),
                fields: String::new(),
            };
            event.record(&mut visitor);
            let mut stderr = io::stderr().lock();
            if visitor.fields.is_empty() {
                let _ = writeln!(stderr, "{ts_ms} {level_str} {}", visitor.message);
            } else {
                let _ = writeln!(
                    stderr,
                    "{ts_ms} {level_str} {} {}",
                    visitor.message, visitor.fields
                );
            }
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct JsonVisitor {
    fields: Map<String, Value>,
}

impl Visit for JsonVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), Value::from(format!("{value:?}")));
    }
}

struct TextVisitor {
    message: String,
    fields: String,
}

impl Visit for TextVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            self.fields.push_str(field.name());
            self.fields.push('=');
            self.fields.push_str(value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        use fmt::Write as _;
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value:?}", field.name());
        }
    }
}
