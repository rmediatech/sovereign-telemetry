# Changelog — `sovereign-telemetry`

## [0.1.0] - 2026-11-29
### Added
- Unified OJP `TelemetryEngine` with simultaneous `RetentionTier::Forensic` and `RetentionTier::Ephemeral` SQLite WAL tables + optional NDJSON sink.
- Zero-PII HTTP classifiers (`classify_asset`, `classify_os`, `extract_referrer_host`).
- `extern "C"` FFI + C header (`include/sovereign_telemetry.h`).
- Standalone `sovereign-telemetry` CLI (`record`, `query`, `prune`, `report`).
- 3D Reality Crucible test suite (`tests/crucible_3d_tests.rs`).
