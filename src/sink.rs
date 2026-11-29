//! # Sovereign Dual-Lane Telemetry Sink (SQLite WAL + Raw NDJSON)
//! Keeps `forensic_events` (long-term) and `ephemeral_events` (short-term) strictly isolated.

use crate::event::{now_ms, RetentionTier, TelemetryEvent};
use crate::ring::TelemetryRing;
use parking_lot::Mutex;
use rusqlite::{params, Connection, OpenFlags};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("SQLite storage error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("Filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS forensic_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    lineage         TEXT NOT NULL,
    trace_id        TEXT NOT NULL,
    span_id         TEXT NOT NULL,
    parent_span_id  TEXT,
    app             TEXT NOT NULL,
    namespace       TEXT NOT NULL,
    node_id         TEXT NOT NULL,
    actor_id        TEXT,
    action          TEXT NOT NULL,
    severity        TEXT NOT NULL,
    status_code     INTEGER,
    duration_ns     INTEGER NOT NULL,
    ts_ms           INTEGER NOT NULL,
    metadata_json   TEXT
);
CREATE INDEX IF NOT EXISTS idx_forensic_trace ON forensic_events(trace_id, ts_ms);
CREATE INDEX IF NOT EXISTS idx_forensic_app_ns ON forensic_events(app, namespace, ts_ms);

CREATE TABLE IF NOT EXISTS ephemeral_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    lineage         TEXT NOT NULL,
    trace_id        TEXT NOT NULL,
    span_id         TEXT NOT NULL,
    parent_span_id  TEXT,
    app             TEXT NOT NULL,
    namespace       TEXT NOT NULL,
    node_id         TEXT NOT NULL,
    actor_id        TEXT,
    action          TEXT NOT NULL,
    severity        TEXT NOT NULL,
    status_code     INTEGER,
    duration_ns     INTEGER NOT NULL,
    ts_ms           INTEGER NOT NULL,
    metadata_json   TEXT
);
CREATE INDEX IF NOT EXISTS idx_ephemeral_ts ON ephemeral_events(ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_ephemeral_trace ON ephemeral_events(trace_id, ts_ms);
"#;

/// Unified OJP Telemetry Engine (In-Memory Ring + SQLite WAL + Optional Raw NDJSON)
#[derive(Clone)]
pub struct TelemetryEngine {
    pub ring: Arc<TelemetryRing>,
    conn: Arc<Mutex<Connection>>,
    ndjson_path: Option<PathBuf>,
    ndjson_lock: Arc<Mutex<()>>,
    dropped: Arc<AtomicU64>,
}

impl TelemetryEngine {
    /// Open or initialize a persistent telemetry database + optional raw NDJSON stream
    pub fn open<P: AsRef<Path>>(
        db_path: P,
        ndjson_path: Option<PathBuf>,
        ring_capacity: usize,
    ) -> Result<Self, TelemetryError> {
        let p = db_path.as_ref();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(p, flags)?;
        conn.execute_batch(SCHEMA_SQL)?;

        if let Some(ref nd) = ndjson_path {
            if let Some(parent) = nd.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
        }

        Ok(Self {
            ring: Arc::new(TelemetryRing::new(ring_capacity)),
            conn: Arc::new(Mutex::new(conn)),
            ndjson_path,
            ndjson_lock: Arc::new(Mutex::new(())),
            dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Open ephemeral in-memory engine for isolated tests
    pub fn open_in_memory(ring_capacity: usize) -> Result<Self, TelemetryError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            ring: Arc::new(TelemetryRing::new(ring_capacity)),
            conn: Arc::new(Mutex::new(conn)),
            ndjson_path: None,
            ndjson_lock: Arc::new(Mutex::new(())),
            dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Record an empirical event into Ring + SQLite WAL + optional raw NDJSON
    pub fn record(&self, event: TelemetryEvent) {
        self.ring.push(event.clone());

        if let Some(ref nd_path) = self.ndjson_path {
            if let Ok(line) = serde_json::to_string(&event) {
                let _g = self.ndjson_lock.lock();
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(nd_path) {
                    let _ = writeln!(f, "{}", line);
                }
            }
        }

        let table = match event.tier {
            RetentionTier::Forensic => "forensic_events",
            RetentionTier::Ephemeral => "ephemeral_events",
        };
        let sql = format!(
            "INSERT INTO {} (
                lineage, trace_id, span_id, parent_span_id, app, namespace,
                node_id, actor_id, action, severity, status_code, duration_ns, ts_ms, metadata_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            table
        );

        let guard = self.conn.lock();
        if guard
            .execute(
                &sql,
                params![
                    event.lineage,
                    event.trace_id,
                    event.span_id,
                    event.parent_span_id,
                    event.app,
                    event.namespace,
                    event.node_id,
                    event.actor_id,
                    event.action,
                    event.severity.as_str(),
                    event.status_code.map(|c| c as i64),
                    event.duration_ns as i64,
                    event.ts_ms,
                    event.metadata_json,
                ],
            )
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Enforce rolling TTL retention across both tables
    pub fn prune(&self, forensic_days: i64, ephemeral_days: i64) -> Result<(usize, usize), TelemetryError> {
        let now = now_ms();
        let f_cutoff = now - (forensic_days.max(1) * 86_400 * 1000);
        let e_cutoff = now - (ephemeral_days.max(1) * 86_400 * 1000);
        let guard = self.conn.lock();
        let f_del = guard.execute("DELETE FROM forensic_events WHERE ts_ms < ?1", params![f_cutoff])?;
        let e_del = guard.execute("DELETE FROM ephemeral_events WHERE ts_ms < ?1", params![e_cutoff])?;
        Ok((f_del, e_del))
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn conn(&self) -> &Arc<Mutex<Connection>> {
        &self.conn
    }
}
