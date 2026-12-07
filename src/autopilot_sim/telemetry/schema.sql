-- sim_telemetry.db schema. Shared contract (see AGENTS.md): change with both agents aware.
-- Never store tokens, SAS query strings, or secrets here. URLs are stored host+path only.
-- All timestamps are UTC ISO-8601 strings.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL
);

-- A resolved Autopilot payload: profile + ESP + assigned apps/policies/scripts, as read from Graph.
CREATE TABLE IF NOT EXISTS payloads (
    payload_id       TEXT PRIMARY KEY,           -- pl-YYYYMMDD-HHMMSS-xxxx
    profile_id       TEXT NOT NULL,
    profile_name     TEXT,
    target_group_ids TEXT NOT NULL DEFAULT '[]', -- JSON array
    resolved_at      TEXT NOT NULL,
    graph_ms         REAL,                       -- wall time of the whole resolve
    app_count        INTEGER,
    policy_count     INTEGER,
    script_count     INTEGER,
    payload_json     TEXT NOT NULL               -- full resolved document
);

CREATE TABLE IF NOT EXISTS runs (
    run_id       TEXT PRIMARY KEY,               -- run-YYYYMMDD-HHMMSS
    payload_id   TEXT REFERENCES payloads(payload_id),
    status       TEXT NOT NULL CHECK (status IN ('queued','running','busy','succeeded','failed','cancelled')),
    dry_run      INTEGER NOT NULL DEFAULT 0,     -- 1 = host phases only, no VM
    created_at   TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT,
    runner_exit  INTEGER,                        -- Invoke-SimBuild.ps1 exit code
    error        TEXT,
    host         TEXT,
    notes        TEXT
);

-- One row per timed step. The waterfall is just spans ordered by started_at.
CREATE TABLE IF NOT EXISTS spans (
    span_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    source       TEXT NOT NULL CHECK (source IN ('host','guest')),
    phase        TEXT NOT NULL,                  -- graph_resolve, cdn_download, decrypt, vm_provision, vm_boot,
                                                 -- payload_copy, settings_catalog, script_exec, app_install,
                                                 -- detection_eval, vm_teardown
    name         TEXT NOT NULL,                  -- app/policy/script display name, or step name
    started_at   TEXT NOT NULL,
    ended_at     TEXT,
    duration_ms  REAL,
    status       TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','failed','skipped','simulated')),
    bytes        INTEGER,
    exit_code    INTEGER,
    detail_json  TEXT
);
CREATE INDEX IF NOT EXISTS ix_spans_run ON spans(run_id, started_at);

-- Every Graph GET, for latency analysis. run_id or payload_id (or neither, for tenant_list_profiles).
CREATE TABLE IF NOT EXISTS graph_calls (
    call_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    payload_id   TEXT,
    run_id       TEXT,
    method       TEXT NOT NULL CHECK (method = 'GET'),
    path         TEXT NOT NULL,                  -- no query string secrets; Graph has none, but stay consistent
    status_code  INTEGER,
    started_at   TEXT NOT NULL,
    duration_ms  REAL NOT NULL,
    bytes        INTEGER,
    request_id   TEXT                            -- Graph request-id header, for support cases
);
CREATE INDEX IF NOT EXISTS ix_graph_calls_payload ON graph_calls(payload_id);

-- Content transfers (CDN/blob/UNC) with throughput.
CREATE TABLE IF NOT EXISTS downloads (
    download_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    app_id       TEXT NOT NULL,
    app_name     TEXT,
    source_kind  TEXT NOT NULL CHECK (source_kind IN ('https','file')),
    source_host  TEXT,                           -- host only, never the SAS query
    bytes        INTEGER NOT NULL,
    ttfb_ms      REAL,
    duration_ms  REAL NOT NULL,
    mbps         REAL,                           -- megabits per second
    sha256       TEXT,
    cache_hit    INTEGER NOT NULL DEFAULT 0
);

-- Single-row lease mirroring the Global\AutopilotSim-HyperV mutex, for status reporting.
CREATE TABLE IF NOT EXISTS hyperv_lock (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    holder       TEXT,                           -- 'mcp-server' or 'terminal'
    run_id       TEXT,
    pid          INTEGER,
    acquired_at  TEXT
);
INSERT OR IGNORE INTO hyperv_lock (id) VALUES (1);

INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));
