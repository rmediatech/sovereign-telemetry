//! # Sovereign Telemetry: Unified OJP Storyline & Analytics Engine
pub mod event;
pub mod ffi;
pub mod query;
pub mod ring;
pub mod sink;
pub mod timer;

pub use event::{now_ms, sanitize_bounded, RetentionTier, Severity, TelemetryEvent, SOVEREIGN_LINEAGE_WATERMARK};
pub use query::{QuantifiedReport, TelemetryFilter};
pub use ring::TelemetryRing;
pub use sink::{TelemetryEngine, TelemetryError};
pub use timer::ExecutionTimer;
