//! # Sovereign Storyline & Quantification Query Engine
//! Reconstructs end-to-end empirical storylines across apps, nodes, and namespaces.

use crate::event::{RetentionTier, Severity, TelemetryEvent};
use crate::sink::{TelemetryEngine, TelemetryError};
use rusqlite::params;
use serde::Serialize;
use std::collections::BTreeMap;

/// Filter Criteria for Precision Querying
#[derive(Debug, Default, Clone)]
pub struct TelemetryFilter {
    pub trace_id: Option<String>,
    pub app: Option<String>,
    pub namespace: Option<String>,
    pub node_id: Option<String>,
    pub severity: Option<String>,
    pub since_ms: Option<i64>,
    pub limit: usize,
}

/// Aggregated Quantitative Ecosystem Report
#[derive(Debug, Clone, Serialize)]
pub struct QuantifiedReport {
    pub total_events: usize,
    pub forensic_count: usize,
    pub ephemeral_count: usize,
    pub security_alerts: usize,
    pub errors: usize,
    pub max_duration_ns: u64,
    pub avg_duration_ns: u64,
    pub by_app: BTreeMap<String, usize>,
    pub by_node: BTreeMap<String, usize>,
}

impl TelemetryEngine {
    /// Reconstruct the complete chronological storyline for a `trace_id` across all apps & tiers
    pub fn story(&self, trace_id: &str) -> Result<Vec<TelemetryEvent>, TelemetryError> {
        let mut events = self.query(&TelemetryFilter {
            trace_id: Some(trace_id.to_string()),
            limit: 1000,
            ..Default::default()
        })?;
        events.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.span_id.cmp(&b.span_id)));
        Ok(events)
    }

    /// Filter events across both forensic and ephemeral lanes
    pub fn query(&self, filter: &TelemetryFilter) -> Result<Vec<TelemetryEvent>, TelemetryError> {
        let mut results = Vec::new();
        let limit = if filter.limit == 0 { 200 } else { filter.limit.min(5000) };

        let guard = self.conn().lock();
        for (table, tier) in [
            ("forensic_events", RetentionTier::Forensic),
            ("ephemeral_events", RetentionTier::Ephemeral),
        ] {
            let mut clauses = Vec::new();
            let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

            if let Some(ref t) = filter.trace_id {
                clauses.push("trace_id = ?".to_string());
                bind_vals.push(t.clone().into());
            }
            if let Some(ref a) = filter.app {
                clauses.push("app = ?".to_string());
                bind_vals.push(a.clone().into());
            }
            if let Some(ref ns) = filter.namespace {
                clauses.push("namespace LIKE ?".to_string());
                bind_vals.push(format!("{}%", ns).into());
            }
            if let Some(ref n) = filter.node_id {
                clauses.push("node_id = ?".to_string());
                bind_vals.push(n.clone().into());
            }
            if let Some(ref s) = filter.severity {
                clauses.push("severity = ?".to_string());
                bind_vals.push(s.clone().into());
            }
            if let Some(since) = filter.since_ms {
                clauses.push("ts_ms >= ?".to_string());
                bind_vals.push(since.into());
            }

            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", clauses.join(" AND "))
            };
            let sql = format!(
                "SELECT lineage, trace_id, span_id, parent_span_id, app, namespace, node_id,
                        actor_id, action, severity, status_code, duration_ns, ts_ms, metadata_json
                 FROM {} {} ORDER BY ts_ms DESC LIMIT ?",
                table, where_sql
            );
            bind_vals.push((limit as i64).into());

            let mut stmt = guard.prepare(&sql)?;
            let params_refs: Vec<&dyn rusqlite::ToSql> =
                bind_vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
            let rows = stmt.query_map(params_refs.as_slice(), |r| {
                let sev_str: String = r.get(9)?;
                let severity = match sev_str.as_str() {
                    "TRACE" => Severity::Trace,
                    "WARN" => Severity::Warn,
                    "ERROR" => Severity::Error,
                    "SECURITY_ALERT" => Severity::SecurityAlert,
                    _ => Severity::Info,
                };
                let sc: Option<i64> = r.get(10)?;
                Ok(TelemetryEvent {
                    lineage: r.get(0)?,
                    trace_id: r.get(1)?,
                    span_id: r.get(2)?,
                    parent_span_id: r.get(3)?,
                    app: r.get(4)?,
                    namespace: r.get(5)?,
                    node_id: r.get(6)?,
                    actor_id: r.get(7)?,
                    action: r.get(8)?,
                    severity,
                    tier,
                    status_code: sc.map(|v| v as u16),
                    duration_ns: r.get::<_, i64>(11)? as u64,
                    ts_ms: r.get(12)?,
                    metadata_json: r.get(13)?,
                })
            })?;

            for row in rows.flatten() {
                results.push(row);
            }
        }

        results.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms));
        results.truncate(limit);
        Ok(results)
    }

    /// Quantify ecosystem health, anomalies, and latency distributions
    pub fn quantify(&self, since_ms: Option<i64>) -> Result<QuantifiedReport, TelemetryError> {
        let events = self.query(&TelemetryFilter {
            since_ms,
            limit: 5000,
            ..Default::default()
        })?;

        let mut report = QuantifiedReport {
            total_events: events.len(),
            forensic_count: 0,
            ephemeral_count: 0,
            security_alerts: 0,
            errors: 0,
            max_duration_ns: 0,
            avg_duration_ns: 0,
            by_app: BTreeMap::new(),
            by_node: BTreeMap::new(),
        };

        let mut total_dur: u128 = 0;
        for ev in &events {
            match ev.tier {
                RetentionTier::Forensic => report.forensic_count += 1,
                RetentionTier::Ephemeral => report.ephemeral_count += 1,
            }
            if ev.severity == Severity::SecurityAlert {
                report.security_alerts += 1;
            }
            if ev.severity == Severity::Error {
                report.errors += 1;
            }
            report.max_duration_ns = report.max_duration_ns.max(ev.duration_ns);
            total_dur += ev.duration_ns as u128;
            *report.by_app.entry(ev.app.clone()).or_insert(0) += 1;
            *report.by_node.entry(ev.node_id.clone()).or_insert(0) += 1;
        }
        if !events.is_empty() {
            report.avg_duration_ns = (total_dur / events.len() as u128) as u64;
        }

        let _ = params![0]; // keep rusqlite::params import clean if needed
        Ok(report)
    }
}
