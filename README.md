# Sovereign Telemetry (`sovereign-telemetry`)

[![Rust CI](https://github.com/rmediatech/sovereign-telemetry/actions/workflows/ci.yml/badge.svg)](https://github.com/rmediatech/sovereign-telemetry/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.1.0-emerald.svg)](https://github.com/rmediatech/sovereign-telemetry)
[![License](https://img.shields.io/badge/license-Proprietary%20%7C%20Sovereign-blue.svg)](https://rmediatech.com/terms)
[![Lineage](https://img.shields.io/badge/SOVEREIGN--SIBLING--01-4E428019A109578B-gold.svg)](https://rmediatech.com)

**Unified Single Source of Truth (SST) Telemetry, Storyline & Ephemeral Analytics Engine for the RMediaTech Sovereign Ecosystem.**

Zero-cloud, zero-external-SDK, SQLite WAL + NDJSON + Lock-Free Ring Buffer + C/C++/Java FFI + CLI.

---

## Architecture (Radical OJP)

| Module | Single Responsibility |
| :--- | :--- |
| `src/event.rs` | Canonical `TelemetryEvent`, `Severity`, `RetentionTier` (`Forensic` & `Ephemeral`), `SOVEREIGN_LINEAGE_WATERMARK`, ANSI/bounds sanitization |
| `src/timer.rs` | Nanosecond `ExecutionTimer` with automatic span timing |
| `src/ring.rs` | Bounded lock-free-style `TelemetryRing` in-memory hot buffer |
| `src/sink.rs` | `TelemetryEngine` dual-tier SQLite WAL (`forensic_events` + `ephemeral_events`) & optional NDJSON sink with TTL pruning |
| `src/query.rs` | `TelemetryFilter` & `QuantifiedReport` aggregation |
| `src/classify.rs` | Zero-PII HTTP classifiers (`classify_asset`, `classify_os`, `extract_referrer_host`) |
| `src/ffi.rs` | `extern "C"` ABI + [`include/sovereign_telemetry.h`](include/sovereign_telemetry.h) for C, C++, Go, and Java/JNI |
| `src/main.rs` | Standalone `sovereign-telemetry` CLI (`record`, `query`, `prune`, `report`) |

---

## Dual-Tier Retention (`Forensic` + `Ephemeral`)

Both retention tiers run simultaneously in the same `TelemetryEngine`:
- **`RetentionTier::Forensic`**: Security blocks, WAF/Mirage traps, billing/ledger events, and 4xx/5xx incidents (`forensic_events` table, 14d+ TTL).
- **`RetentionTier::Ephemeral`**: Lightweight visitor asset/OS/referrer insights (`ephemeral_events` table, 7d rolling TTL, zero raw PII).

---

## Quickstart

### Rust (`Cargo.toml`)
```toml
sovereign-telemetry = { path = "../sovereign-telemetry" }
```

```rust
use sovereign_telemetry::{RetentionTier, Severity, TelemetryEngine, TelemetryEvent};

let engine = TelemetryEngine::open("telemetry.db", None, 2048)?;
let ev = TelemetryEvent::new("propylea", "waf.block", "lin", "tr-1", "sp-1", "GET /.env", Severity::Warn, RetentionTier::Forensic)
    .with_actor("203.0.113.42")
    .with_timing(Some(403), 120_000);
engine.record(ev);
```

### CLI
```bash
sovereign-telemetry --db telemetry.db report
sovereign-telemetry --db telemetry.db prune --forensic-days 14 --ephemeral-days 7
```
