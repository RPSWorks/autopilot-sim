"""Launch scripts/Invoke-SimBuild.ps1 (PowerShell 7) and wait for it.

Parameters here mirror the script's param() block. That is a shared contract
(AGENTS.md): Antigravity owns the script, Claude owns this bridge; change both together.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

from ..config import SCRIPTS_DIR, HyperVConfig

EXIT_OK = 0
EXIT_PHASE_FAILED = 1
EXIT_HOST_NOT_READY = 2
EXIT_BUSY = 75


@dataclass(frozen=True)
class RunnerResult:
    exit_code: int
    telemetry_path: Path
    log_path: Path


def build_argv(hv: HyperVConfig, run_id: str, payload_dir: Path, run_dir: Path) -> list[str]:
    argv = [
        hv.pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-File", str(SCRIPTS_DIR / "Invoke-SimBuild.ps1"),
        "-RunId", run_id,
        "-PayloadPath", str(payload_dir),
        "-RunDir", str(run_dir),
        "-BaseVhdx", hv.base_vhdx,
        "-WorkDir", hv.work_dir,
        "-SwitchName", hv.switch_name,
        "-MemoryGB", str(hv.memory_gb),
        "-CpuCount", str(hv.cpu_count),
        "-BootTimeoutSec", str(hv.boot_timeout_sec),
        "-GuestCredentialSecret", hv.guest_credential_secret,
    ]
    if hv.unattend_path:
        argv += ["-UnattendPath", hv.unattend_path]
    return argv


async def run_build(hv: HyperVConfig, run_id: str, payload_dir: Path, run_dir: Path) -> RunnerResult:
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / "runner.log"
    # ASSUMPTION: the MCP server runs elevated (or as a Hyper-V Administrators member),
    # because the child pwsh inherits its token and the Hyper-V cmdlets need it.
    proc = await asyncio.create_subprocess_exec(
        *build_argv(hv, run_id, payload_dir, run_dir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    assert proc.stdout
    with open(log_path, "wb") as log:
        while line := await proc.stdout.readline():
            log.write(line)
            log.flush()
    code = await proc.wait()
    return RunnerResult(code, run_dir / "telemetry.json", log_path)
