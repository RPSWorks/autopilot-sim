"""Loads config/sim.toml (falls back to config/sim.example.toml for paths/ports only)."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "config"
SCRIPTS_DIR = REPO_ROOT / "scripts"

FORBIDDEN_PORTS = {8765}  # pci-nessus-translator

# Zero-setup auth: Microsoft's first-party public client "Microsoft Graph Command Line Tools"
# (formerly "Microsoft Graph PowerShell"). No custom Entra app registration needed.
GRAPH_CLI_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
DEFAULT_TENANT = "organizations"


@dataclass(frozen=True)
class HyperVConfig:
    base_vhdx: str
    work_dir: str
    switch_name: str
    memory_gb: int = 4
    cpu_count: int = 2
    boot_timeout_sec: int = 900
    guest_credential_secret: str = "AutopilotSimGuestAdmin"
    pwsh: str = "pwsh.exe"
    unattend_path: str | None = None


@dataclass(frozen=True)
class SimConfig:
    host: str
    port: int
    path: str
    tenant_id: str
    client_id: str
    graph_version: str
    strict_scopes: bool
    token_cache: Path
    db_path: Path
    payload_cache: Path
    cdn_cache: Path
    runs_dir: Path
    hyperv: HyperVConfig
    scopes: tuple[str, ...]
    # app id -> local path of the .intunewin produced by IntuneWinAppUtil (see intunewin/downloader.py)
    intunewin_sources: dict[str, str] = field(default_factory=dict)
    is_example: bool = False


def _abs(p: str) -> Path:
    path = Path(p)
    return path if path.is_absolute() else REPO_ROOT / path


def load_scopes(path: Path | None = None) -> tuple[str, ...]:
    data = json.loads((path or CONFIG_DIR / "scopes.json").read_text(encoding="utf-8"))
    return tuple(data["scopes"])


def load_config(path: Path | None = None) -> SimConfig:
    cfg_path = path or CONFIG_DIR / "sim.toml"
    is_example = False
    if not cfg_path.exists():
        cfg_path = CONFIG_DIR / "sim.example.toml"
        is_example = True
    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))

    server = raw.get("server", {})
    host = server.get("host", "127.0.0.1")
    port = int(server.get("port", 8766))
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"server.host must be loopback, got {host!r}")
    if port in FORBIDDEN_PORTS:
        raise ValueError(f"port {port} is reserved for another project")

    tenant = raw.get("tenant", {})
    paths = raw.get("paths", {})
    hv = raw.get("hyperv", {})

    return SimConfig(
        host=host,
        port=port,
        path=server.get("path", "/mcp"),
        tenant_id=tenant.get("tenant_id") or DEFAULT_TENANT,
        client_id=tenant.get("client_id") or GRAPH_CLI_CLIENT_ID,
        graph_version=tenant.get("graph_version", "beta"),
        strict_scopes=bool(tenant.get("strict_scopes", False)),
        token_cache=_abs(tenant.get("token_cache", "data/.msal_cache.bin")),
        db_path=_abs(paths.get("db", "data/sim_telemetry.db")),
        payload_cache=_abs(paths.get("payload_cache", "data/payload_cache")),
        cdn_cache=_abs(paths.get("cdn_cache", "data/cdn_cache.json")),
        runs_dir=_abs(paths.get("runs", "runs")),
        hyperv=HyperVConfig(
            base_vhdx=hv.get("base_vhdx", ""),
            work_dir=hv.get("work_dir", ""),
            switch_name=hv.get("switch_name", "AutopilotSim-NAT"),
            memory_gb=int(hv.get("memory_gb", 4)),
            cpu_count=int(hv.get("cpu_count", 2)),
            boot_timeout_sec=int(hv.get("boot_timeout_sec", 900)),
            guest_credential_secret=hv.get("guest_credential_secret", "AutopilotSimGuestAdmin"),
            pwsh=hv.get("pwsh", "pwsh.exe"),
            unattend_path=hv.get("unattend_path"),
        ),
        scopes=load_scopes(),
        intunewin_sources=dict(raw.get("intunewin_sources", {})),
        is_example=is_example,
    )
