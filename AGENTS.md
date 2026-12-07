# AGENTS.md — autopilot-sim

This repo is worked on by two agents that share one MCP server:
**`http://127.0.0.1:8766/mcp`** (Streamable HTTP). Port `8765` belongs to
`pci-nessus-translator`; never bind or reuse it here.

## Prime directive (applies to every agent, every change)

autopilot-sim **reads** the production Entra/Intune tenant and **simulates**
builds in a local, disposable Hyper-V VM. It must never write to production.

- Graph scopes are exactly the four in `config/scopes.json`, all `*.Read.All`:
  `DeviceManagementConfiguration.Read.All`, `DeviceManagementApps.Read.All`,
  `DeviceManagementServiceConfig.Read.All`, `Group.Read.All`.
  Adding any other scope, especially `*.ReadWrite.*`, is out of bounds.
- The Graph client issues `GET` only. `auth/readonly_guard.py` enforces this and
  refuses tokens that carry any write scope. Do not bypass or weaken it.
- Zero-setup auth: `tenant_id = "organizations"` + the Microsoft Graph Command Line Tools
  public client `14d82eec-204b-4c2f-b7e8-296a70dab67e`. No custom Entra app registration.
- No Autopilot device import, no hardware-hash upload, no Entra device
  registration, no Intune enrollment, no on-prem AD domain join from the VM.
  The guest stays on a NAT-only vSwitch with no route to corporate AD.
- The VM disk is a differencing child of `Base.vhdx`. The base is never
  written to; the child is destroyed at the end of every run, pass or fail.

- App content comes from `data/cdn_cache.json` (captured CDN URL + keys) or a local/SMB
  `.intunewin` (see `intunewin/downloader.py`). Never try to obtain content or keys by
  enrolling or impersonating a device. Keys stay in `data/`; never write them to SQLite or logs.

If a task appears to need any of the above, stop and ask the repo owner.

## Roles

### Claude (Claude Desktop) — internals and analysis
Owns, and is the default editor of:
- `src/autopilot_sim/server.py` and `src/autopilot_sim/tools/*` (the 6 MCP tools)
- `src/autopilot_sim/auth/*`, `src/autopilot_sim/graph/*` (MSAL, read-only guard, Graph GET client, resolvers)
- `src/autopilot_sim/intunewin/*` (CDN download, AES/HMAC decrypt, detection rules)
- `src/autopilot_sim/telemetry/*` (SQLite schema, waterfall, run diffs)
- `tests/*` for the above
- Diagnostic analysis: reading `sim_get_waterfall` / `sim_diff_runs` output and
  explaining where build time went.

### Google Antigravity — orchestration and live runs
Owns, and is the default editor of:
- `scripts/*.ps1` and `scripts/modules/AutopilotSim/*` (PowerShell 7 Hyper-V runner)
- `src/autopilot_sim/hyperv/runner_bridge.py` parameters that mirror the PS script
- Repo hygiene: `pyproject.toml`, `.gitignore`, `README.md`, venv setup
- Local terminal execution: starting the server, running `Test-SimHostReadiness.ps1`,
  and live Hyper-V test runs (via `sim_run_build` or `Invoke-SimBuild.ps1` directly).

### Shared contracts (change only with both sides updated in the same commit)
- MCP tool names and argument shapes (exactly 6 tools; do not add tools without the repo owner).
- `src/autopilot_sim/telemetry/schema.sql`.
- The guest telemetry JSON format written by `Get-SimTelemetry.ps1` and read by
  `telemetry/waterfall.py::ingest_guest_events` (see "Telemetry contract" below).
- `Invoke-SimBuild.ps1` parameters and exit codes, used by `hyperv/runner_bridge.py`.

## Hyper-V mutex

Only one VM build runs at a time on this host.
- Authoritative lock: the Windows named mutex `Global\AutopilotSim-HyperV`,
  taken by `Invoke-SimBuild.ps1`. That covers runs started from the MCP server
  *and* runs Antigravity starts directly in a terminal.
- The Python server also holds an in-process lock plus a lease row in
  `hyperv_lock` so `sim_run_build` can answer "busy" quickly and say who holds it.
- `Invoke-SimBuild.ps1` exits **75** when the mutex is held. Treat that as busy, not failure.

## Exit codes for `Invoke-SimBuild.ps1`
| code | meaning |
|---|---|
| 0  | build completed, telemetry written |
| 1  | build ran but a phase failed (telemetry still written) |
| 2  | host not ready (Hyper-V, switch, base disk, credential) |
| 75 | Hyper-V mutex busy |

## Telemetry contract
`Get-SimTelemetry.ps1` writes `telemetry.json` in the run folder:
```json
{ "run_id": "run-20261207-045500", "host": "...", "events": [
  { "phase": "app_install", "name": "7-Zip", "start": "ISO-8601", "end": "ISO-8601",
    "status": "ok|failed|skipped", "exit_code": 0, "detail": { } } ] }
```
Phases used: `vm_provision`, `vm_boot`, `payload_copy`, `guest_preflight`, `script_exec`,
`settings_catalog`, `app_install`, `detection_eval`, `vm_teardown`.
Host-side phases recorded by Python: `graph_resolve`, `cdn_download`, `decrypt`.

## Working rules
- Run the server: `python -m autopilot_sim.server` (from the venv).
- Tests run without a tenant or Hyper-V: `pytest -q`.
- Assumptions are marked `# ASSUMPTION:` (Python) or `# ASSUMPTION:` (PowerShell).
  Resolve them by testing, then delete the marker.
- Never commit `data/`, `runs/`, `*.db`, `*.avhdx`, `.msal_cache*`, or `config/sim.toml`.
- Do not push or create a remote without the repo owner's go-ahead.
