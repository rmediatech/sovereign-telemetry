#ifndef SOVEREIGN_TELEMETRY_H
#define SOVEREIGN_TELEMETRY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct StEngineHandle StEngineHandle;

/* Severity levels */
#define ST_SEV_TRACE          0
#define ST_SEV_INFO           1
#define ST_SEV_WARN           2
#define ST_SEV_ERROR          3
#define ST_SEV_SECURITY_ALERT 4

/* Retention tiers */
#define ST_TIER_EPHEMERAL     0
#define ST_TIER_FORENSIC      1

StEngineHandle* st_engine_open(const char* db_path, const char* ndjson_path, uint32_t ring_capacity);

int st_record_event(
    StEngineHandle* handle,
    const char* app,
    const char* namespace,
    const char* node_id,
    const char* trace_id,
    const char* span_id,
    const char* action,
    int severity,
    int tier,
    int status_code,
    uint64_t duration_ns
);

int st_prune(StEngineHandle* handle, int64_t forensic_days, int64_t ephemeral_days);
void st_engine_close(StEngineHandle* handle);

#ifdef __cplusplus
}
#endif

#endif /* SOVEREIGN_TELEMETRY_H */
