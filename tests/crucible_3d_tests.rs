use sovereign_telemetry::{
    ExecutionTimer, RetentionTier, Severity, TelemetryEngine, TelemetryEvent, TelemetryFilter,
    SOVEREIGN_LINEAGE_WATERMARK,
};
use tempfile::tempdir;

#[test]
fn test_dim1_golden_path_cross_app_storyline_and_quantification() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("telemetry.db");
    let ndjson_path = dir.path().join("telemetry.ndjson");
    let engine = TelemetryEngine::open(&db_path, Some(ndjson_path.clone()), 128).unwrap();

    let timer = ExecutionTimer::start();
    // Cross-app storyline hopping from propylea -> phylax -> rmediatech -> sovereign-db
    engine.record(
        TelemetryEvent::new(
            "propylea",
            "ingress::tls",
            "lin-node-1",
            "trace-abc-001",
            "span-1",
            "ACCEPT_TLS",
            Severity::Info,
            RetentionTier::Ephemeral,
        )
        .with_timing(Some(200), timer.elapsed_nanos()),
    );

    engine.record(
        TelemetryEvent::new(
            "phylax",
            "waf::inspect",
            "lin-node-1",
            "trace-abc-001",
            "span-2",
            "ALLOW_CLEAN_REQUEST",
            Severity::Info,
            RetentionTier::Forensic,
        )
        .with_parent("span-1")
        .with_actor("tenant_42")
        .with_timing(Some(200), 1200),
    );

    engine.record(
        TelemetryEvent::new(
            "rmediatech",
            "billing::checkout",
            "lin-node-1",
            "trace-abc-001",
            "span-3",
            "STRIPE_SESSION_CREATED",
            Severity::Info,
            RetentionTier::Forensic,
        )
        .with_parent("span-2")
        .with_actor("tenant_42")
        .with_timing(Some(200), 45_000),
    );

    // Separate unrelated event
    engine.record(TelemetryEvent::new(
        "drishti",
        "radar::mmwave",
        "citadel-arch",
        "trace-xyz-999",
        "span-9",
        "TARGET_LOCKED",
        Severity::Info,
        RetentionTier::Ephemeral,
    ));

    // Reconstruct exact storyline for trace-abc-001 across both tables
    let story = engine.story("trace-abc-001").unwrap();
    assert_eq!(story.len(), 3);
    assert_eq!(story[0].app, "propylea");
    assert_eq!(story[1].app, "phylax");
    assert_eq!(story[2].app, "rmediatech");
    assert_eq!(story[2].lineage, SOVEREIGN_LINEAGE_WATERMARK);

    // Filter by namespace prefix
    let billing = engine
        .query(&TelemetryFilter {
            namespace: Some("billing::".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(billing.len(), 1);
    assert_eq!(billing[0].action, "STRIPE_SESSION_CREATED");

    // Verify TSV output has 9 clean tab-delimited columns for awk/sed/lua
    let tsv = story[2].to_tsv_line();
    assert_eq!(tsv.split('\t').count(), 9);

    // Verify raw NDJSON stream exists and has 4 lines
    let raw = std::fs::read_to_string(&ndjson_path).unwrap();
    assert_eq!(raw.lines().count(), 4);

    // Quantify ecosystem report
    let report = engine.quantify(None).unwrap();
    assert_eq!(report.total_events, 4);
    assert_eq!(report.forensic_count, 2);
    assert_eq!(report.ephemeral_count, 2);
    assert_eq!(report.by_app.get("rmediatech"), Some(&1));
    assert_eq!(report.by_node.get("citadel-arch"), Some(&1));
}

#[test]
fn test_dim2_adversarial_ansi_injection_and_allocation_bomb_defense() {
    let engine = TelemetryEngine::open_in_memory(64).unwrap();
    let huge_payload = "A".repeat(100_000);
    let malicious_action = "\x1b[31mFAKE_ROOT_SHELL\x1b[0m\t\ninjected";

    let ev = TelemetryEvent::new(
        "phylax",
        "waf::trap",
        "lin-node-1",
        "trace-red-1",
        "span-red",
        malicious_action,
        Severity::SecurityAlert,
        RetentionTier::Forensic,
    )
    .with_metadata(&huge_payload);

    engine.record(ev);

    let stored = engine.story("trace-red-1").unwrap();
    assert_eq!(stored.len(), 1);
    assert!(!stored[0].action.contains('\x1b'));
    assert!(!stored[0].action.contains('\n'));
    assert!(!stored[0].to_tsv_line().contains('\n'));
    assert!(stored[0].metadata_json.as_ref().unwrap().len() <= 4096);

    let report = engine.quantify(None).unwrap();
    assert_eq!(report.security_alerts, 1);
}

#[test]
fn test_dim3_chaos_ring_overflow_and_ttl_pruning() {
    let engine = TelemetryEngine::open_in_memory(4).unwrap();
    for i in 0..10 {
        let mut ev = TelemetryEvent::new(
            "vigil",
            "probe::health",
            "citadel-arch",
            &format!("trace-{}", i),
            "span-0",
            "PROBE_OK",
            Severity::Info,
            RetentionTier::Ephemeral,
        );
        // Backdate first 5 events by 10 days
        if i < 5 {
            ev.ts_ms -= 10 * 86_400 * 1000;
        }
        engine.record(ev);
    }

    // Ring buffer must stay strictly bounded at capacity=4
    assert_eq!(engine.ring.len(), 4);

    // Prune ephemeral events older than 7 days
    let (f_del, e_del) = engine.prune(14, 7).unwrap();
    assert_eq!(f_del, 0);
    assert_eq!(e_del, 5);

    let report = engine.quantify(None).unwrap();
    assert_eq!(report.ephemeral_count, 5);
}

#[test]
fn test_dim4_c_abi_ffi_roundtrip_and_null_safety() {
    use std::ffi::CString;
    let dir = tempdir().unwrap();
    let db = CString::new(dir.path().join("ffi.db").to_str().unwrap()).unwrap();
    let app = CString::new("c_native_probe").unwrap();
    let ns = CString::new("kernel::net").unwrap();
    let node = CString::new("citadel-arch").unwrap();
    let trace = CString::new("trace-ffi-1").unwrap();
    let span = CString::new("span-ffi-1").unwrap();
    let act = CString::new("SOCKET_BOUND").unwrap();

    unsafe {
        // Null handle must fail gracefully (-1), never panic
        assert_eq!(
            sovereign_telemetry::ffi::st_record_event(
                std::ptr::null_mut(),
                app.as_ptr(),
                ns.as_ptr(),
                node.as_ptr(),
                trace.as_ptr(),
                span.as_ptr(),
                act.as_ptr(),
                1,
                1,
                200,
                500
            ),
            -1
        );

        let handle = sovereign_telemetry::ffi::st_engine_open(db.as_ptr(), std::ptr::null(), 64);
        assert!(!handle.is_null());
        assert_eq!(
            sovereign_telemetry::ffi::st_record_event(
                handle,
                app.as_ptr(),
                ns.as_ptr(),
                node.as_ptr(),
                trace.as_ptr(),
                span.as_ptr(),
                act.as_ptr(),
                4,
                1,
                403,
                950
            ),
            0
        );
        assert_eq!(sovereign_telemetry::ffi::st_prune(handle, 14, 7), 0);
        sovereign_telemetry::ffi::st_engine_close(handle);
    }

    let engine = TelemetryEngine::open(dir.path().join("ffi.db"), None, 16).unwrap();
    let story = engine.story("trace-ffi-1").unwrap();
    assert_eq!(story.len(), 1);
    assert_eq!(story[0].app, "c_native_probe");
    assert_eq!(story[0].severity, Severity::SecurityAlert);
}
