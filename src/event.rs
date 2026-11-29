//! # Sovereign Telemetry Event & Storyline Envelope
//! Defines the canonical, namespaced, ANSI-sanitized event primitive.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Immutable RMediaTech Sibling Lineage Watermark (`SOVEREIGN-SIBLING-01`)
pub const SOVEREIGN_LINEAGE_WATERMARK: &str = "4E428019A109578B";
const MAX_FIELD_BYTES: usize = 4096;

/// Event Retention Classification
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RetentionTier {
    /// Long-term security, billing, and critical incident records (default 14d+ TTL)
    Forensic,
    /// Lightweight operational, asset, and visitor behavior insights (default 7d TTL)
    Ephemeral,
}

/// Event Severity Classification
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Trace,
    Info,
    Warn,
    Error,
    SecurityAlert,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::SecurityAlert => "SECURITY_ALERT",
        }
    }
}

/// Canonical Empirical Telemetry Event
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryEvent {
    pub lineage: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub app: String,
    pub namespace: String,
    pub node_id: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub severity: Severity,
    pub tier: RetentionTier,
    pub status_code: Option<u16>,
    pub duration_ns: u64,
    pub ts_ms: i64,
    pub metadata_json: Option<String>,
}

impl TelemetryEvent {
    /// Construct a sanitized, bounded telemetry event stamped with current epoch ms
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        app: &str,
        namespace: &str,
        node_id: &str,
        trace_id: &str,
        span_id: &str,
        action: &str,
        severity: Severity,
        tier: RetentionTier,
    ) -> Self {
        Self {
            lineage: SOVEREIGN_LINEAGE_WATERMARK.to_string(),
            trace_id: sanitize_bounded(trace_id, 128),
            span_id: sanitize_bounded(span_id, 128),
            parent_span_id: None,
            app: sanitize_bounded(app, 64),
            namespace: sanitize_bounded(namespace, 128),
            node_id: sanitize_bounded(node_id, 64),
            actor_id: None,
            action: sanitize_bounded(action, 256),
            severity,
            tier,
            status_code: None,
            duration_ns: 0,
            ts_ms: now_ms(),
            metadata_json: None,
        }
    }

    pub fn with_parent(mut self, parent_span_id: &str) -> Self {
        self.parent_span_id = Some(sanitize_bounded(parent_span_id, 128));
        self
    }

    pub fn with_actor(mut self, actor_id: &str) -> Self {
        self.actor_id = Some(sanitize_bounded(actor_id, 128));
        self
    }

    pub fn with_timing(mut self, status_code: Option<u16>, duration_ns: u64) -> Self {
        self.status_code = status_code;
        self.duration_ns = duration_ns;
        self
    }

    pub fn with_metadata(mut self, json_str: &str) -> Self {
        self.metadata_json = Some(sanitize_bounded(json_str, MAX_FIELD_BYTES));
        self
    }

    /// Format as tab-separated line for `awk`, `sed`, `cut`, `bash`, and `lua`
    pub fn to_tsv_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.ts_ms,
            self.app,
            self.namespace,
            self.node_id,
            self.trace_id,
            self.severity.as_str(),
            self.action.replace('\t', " "),
            self.status_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
            self.duration_ns
        )
    }
}

/// Current UNIX epoch timestamp in milliseconds
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Strip ANSI escape sequences and control characters, bounding max length
pub fn sanitize_bounded(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if out.len() >= max_bytes {
            break;
        }
        if c == '\x1b' {
            // Skip CSI / OSC escape sequence cleanly
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc.is_ascii_alphabetic() || nc == '~' {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_control() && c != ' ' {
            out.push(' ');
            continue;
        }
        out.push(c);
    }
    out
}
