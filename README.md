# autopilot-sim

Simulates Windows Autopilot builds on this Windows 11 workstation using **read-only**
data from the production Entra/Intune tenant and a **disposable** Hyper-V VM, and
records every phase in SQLite so builds can be timed and compared.

- MCP server: `http://127.0.0.1:8766/mcp` (Streamable HTTP, loopback only)
- Tools (exactly six): `tenant_connect`, `tenant_list_profiles`, `tenant_resolve_payload`,
  `sim_run_build`, `sim_get_waterfall`, `sim_diff_runs`
- Telemetry: `data/sim_telemetry.db`
- Agent roles and guardrails: [AGENTS.md](AGENTS.md)

## What it never does
No Graph writes (GET only, four `*.Read.All` scopes requested, tokens with any write-capable scope refused),
no Autopilot import or hardware-hash upload, no Entra registration, no Intune enrollment,
no AD join. The guest runs on a differencing child of `Base.vhdx` that is deleted after every run.

## Setup
```powershell
git clone https://github.com/RPSWorks/autopilot-sim.git
cd autopilot-sim
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest -q          # no tenant or Hyper-V needed
Copy-Item config\sim.example.toml config\sim.toml   # optional: [hyperv] paths, pin tenant_id
```

**No app registration needed.** By default sign-in uses `tenant_id = "organizations"` and
Microsoft's first-party public client *Microsoft Graph Command Line Tools*
(`14d82eec-204b-4c2f-b7e8-296a70dab67e`, the same one `Connect-MgGraph` uses). The token must carry
`DeviceManagementConfiguration.Read.All`, `DeviceManagementApps.Read.All`,
`DeviceManagementServiceConfig.Read.All` and `Group.Read.All`; `User.Read`, OIDC scopes and other
read-only scopes are tolerated and listed by `tenant_connect` (set `strict_scopes = true` in
`config/sim.toml` to refuse them too); any write-capable scope consented to that client in your tenant
(e.g. `*.ReadWrite.*`, `Directory.AccessAsUser.All`) makes the guard refuse the token.
If those four scopes were never consented for that client, sign-in shows a consent prompt, and
granting it writes a permission grant to Entra: get it pre-consented or cancel.

**Hyper-V host, one shot** (elevated PowerShell 7): creates the work folder, the NAT switch, the
guest credential secret and `Base.vhdx` straight from a Windows 11 Enterprise ISO (no manual install or
sysprep; the base holds no password, each run injects its own unattend into the throwaway child disk),
then writes `config/sim.toml` and runs the readiness check:
```powershell
.\scripts\Initialize-SimHost.ps1 -IsoPath <path to Windows 11 Enterprise ISO>
```
Or do the pieces by hand:

**Guest credential** (local admin of the base image), stored in SecretManagement:
```powershell
Install-Module Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore
Set-Secret -Name AutopilotSimGuestAdmin -Secret (Get-Credential)
```

**Host check** (read-only, changes nothing):
```powershell
pwsh -File scripts\Test-SimHostReadiness.ps1 -BaseVhdx D:\Hyper-V\AutopilotSim\Base.vhdx -WorkDir D:\Hyper-V\AutopilotSim\work -SwitchName AutopilotSim-NAT
```

## Run
```powershell
.\.venv\Scripts\python -m autopilot_sim.server     # elevated, so the runner can drive Hyper-V
```
Then from an MCP client: `tenant_connect` -> `tenant_list_profiles` -> `tenant_resolve_payload(profile_id)`
-> `sim_run_build(payload_id, dry_run=true)` first, then without `dry_run` -> `sim_get_waterfall(run_id)`
-> `sim_diff_runs(a, b)`.

## App content: where the bytes and keys come from
Graph does not expose `fileEncryptionInfo` or a usable `azureStorageUri` to a read-only reader,
so `intunewin/downloader.py` tries, per app, and records "skipped" (never crashes) if none work:
1. `data/cdn_cache.json`: a real Intune CDN URL plus keys you captured earlier from an already
   enrolled test machine. Measures real Azure CDN throughput. SAS URLs expire; expired or 403
   entries fall through. Format is in the module docstring.
2. `[intunewin_sources]` in `config/sim.toml`: the outer `.intunewin` from IntuneWinAppUtil on a
   local/SMB path or https URL (keys are in its `Detection.xml`).
3. A non-null `azureStorageUri` from Graph, only when the cache has keys for it.

## Known limits (marked `ASSUMPTION` / `TODO` in code)
- Settings Catalog is recorded as `simulated` (no MDM channel without enrollment).
- Sequential guest order (settings -> scripts -> apps); real IME interleaves.
- Reboot return codes are recorded, not performed. User-context apps/scripts are skipped.
- Assignment filters, dynamic groups, dependencies/supersedence and non-Win32 apps are not modelled.
- `.avhdx` naming for the child disk falls back to `.vhdx` if `New-VHD` refuses it.
- NAT hides the guest but it can still reach whatever the host routes to; the base image must stay
  workgroup, and the guest preflight aborts if it finds any domain, Entra or MDM join.

## Layout
```
config/            scopes.json (allow-list), sim.example.toml
src/autopilot_sim/ server.py, tools/, auth/, graph/, intunewin/, telemetry/, hyperv/
scripts/           Initialize-SimHost.ps1, Invoke-SimBuild.ps1, Test-SimHostReadiness.ps1, modules/AutopilotSim/
tests/             guard, decryptor, schema/waterfall tests
data/, runs/       runtime output (git-ignored)
```
