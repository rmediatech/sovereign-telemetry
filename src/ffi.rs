//! # Sovereign Telemetry C-ABI (`extern "C"`) Bridge
//! Enables C, C++, Java (JNA/JNI), LuaJIT FFI, and Python ctypes to emit & prune telemetry.

use crate::event::{RetentionTier, Severity, TelemetryEvent};
use crate::sink::TelemetryEngine;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;

/// Opaque Engine Handle for C/C++/Java callers
pub struct StEngineHandle {
    inner: TelemetryEngine,
}

unsafe fn cstr_or<'a>(ptr: *const c_char, default: &'a str) -> &'a str {
    if ptr.is_null() {
        return default;
    }
    CStr::from_ptr(ptr).to_str().unwrap_or(default)
}

/// Open a TelemetryEngine handle. Returns NULL on failure.
#[no_mangle]
pub unsafe extern "C" fn st_engine_open(
    db_path: *const c_char,
    ndjson_path: *const c_char,
    ring_capacity: u32,
) -> *mut StEngineHandle {
    let db = cstr_or(db_path, "data/sovereign_telemetry.db");
    let nd = if ndjson_path.is_null() {
        None
    } else {
        Some(PathBuf::from(cstr_or(ndjson_path, "")))
    };
    match TelemetryEngine::open(db, nd, ring_capacity as usize) {
        Ok(inner) => Box::into_raw(Box::new(StEngineHandle { inner })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Record a telemetry event from C/C++/Java/Lua.
/// `severity`: 0=TRACE, 1=INFO, 2=WARN, 3=ERROR, 4=SECURITY_ALERT
/// `tier`: 0=EPHEMERAL, 1=FORENSIC
#[no_mangle]
pub unsafe extern "C" fn st_record_event(
    handle: *mut StEngineHandle,
    app: *const c_char,
    namespace: *const c_char,
    node_id: *const c_char,
    trace_id: *const c_char,
    span_id: *const c_char,
    action: *const c_char,
    severity: c_int,
    tier: c_int,
    status_code: c_int,
    duration_ns: u64,
) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let eng = &(*handle).inner;
    let sev = match severity {
        0 => Severity::Trace,
        2 => Severity::Warn,
        3 => Severity::Error,
        4 => Severity::SecurityAlert,
        _ => Severity::Info,
    };
    let ret = if tier == 1 {
        RetentionTier::Forensic
    } else {
        RetentionTier::Ephemeral
    };
    let sc = if status_code > 0 && status_code <= 65535 {
        Some(status_code as u16)
    } else {
        None
    };

    let ev = TelemetryEvent::new(
        cstr_or(app, "native"),
        cstr_or(namespace, "ffi"),
        cstr_or(node_id, "local"),
        cstr_or(trace_id, "trace-0"),
        cstr_or(span_id, "span-0"),
        cstr_or(action, "EVENT"),
        sev,
        ret,
    )
    .with_timing(sc, duration_ns);

    eng.record(ev);
    0
}

/// Prune expired rows (returns 0 on success, -1 on error)
#[no_mangle]
pub unsafe extern "C" fn st_prune(
    handle: *mut StEngineHandle,
    forensic_days: i64,
    ephemeral_days: i64,
) -> c_int {
    if handle.is_null() {
        return -1;
    }
    match (*handle).inner.prune(forensic_days, ephemeral_days) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

/// Close and free an engine handle
#[no_mangle]
pub unsafe extern "C" fn st_engine_close(handle: *mut StEngineHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}
