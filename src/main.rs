//! # Sovereign Telemetry CLI (`sovereign-telemetry`)
//! Built-in UNIX-friendly analytics & storyline engine (JSON & TSV for awk/sed/lua/bash).

use sovereign_telemetry::{TelemetryEngine, TelemetryFilter};
use std::env;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let db_path = env::var("SOVEREIGN_TELEMETRY_DB")
        .unwrap_or_else(|_| "data/sovereign_telemetry.db".to_string());
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("stats");
    let tsv = args.iter().any(|a| a == "--tsv");

    let engine = TelemetryEngine::open(&db_path, None, 1024)?;

    match cmd {
        "story" => {
            let trace_id = args.get(2).ok_or("Usage: sovereign-telemetry story <trace_id> [--tsv]")?;
            let events = engine.story(trace_id)?;
            for ev in events {
                println!("{}", if tsv { ev.to_tsv_line() } else { serde_json::to_string(&ev)? });
            }
        }
        "query" => {
            let app = arg_val(&args, "--app");
            let ns = arg_val(&args, "--ns");
            let node = arg_val(&args, "--node");
            let sev = arg_val(&args, "--severity");
            let limit = arg_val(&args, "--limit").and_then(|v| v.parse().ok()).unwrap_or(100);
            let events = engine.query(&TelemetryFilter {
                app,
                namespace: ns,
                node_id: node,
                severity: sev,
                limit,
                ..Default::default()
            })?;
            for ev in events {
                println!("{}", if tsv { ev.to_tsv_line() } else { serde_json::to_string(&ev)? });
            }
        }
        "stats" => {
            let report = engine.quantify(None)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        "prune" => {
            let f_days = arg_val(&args, "--forensic-days").and_then(|v| v.parse().ok()).unwrap_or(14);
            let e_days = arg_val(&args, "--ephemeral-days").and_then(|v| v.parse().ok()).unwrap_or(7);
            let (f_del, e_del) = engine.prune(f_days, e_days)?;
            println!("Pruned forensic={}, ephemeral={}", f_del, e_del);
        }
        _ => {
            eprintln!("Usage: sovereign-telemetry <story <trace_id>|query [--app X] [--ns Y] [--tsv]|stats|prune>");
        }
    }
    Ok(())
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
