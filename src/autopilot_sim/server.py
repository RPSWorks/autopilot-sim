"""FastMCP Streamable HTTP server for autopilot-sim on http://127.0.0.1:8766/mcp.

Exactly six tools: tenant_connect, tenant_list_profiles, tenant_resolve_payload,
sim_run_build, sim_get_waterfall, sim_diff_runs. Adding a tool is a shared-contract
change (AGENTS.md) and needs the repo owner's sign-off.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from fastmcp import FastMCP

from .auth import readonly_guard
from .config import load_config
from .state import AppState
from .tools import sim, tenant

EXPECTED_TOOLS = frozenset(
    {
        "tenant_connect",
        "tenant_list_profiles",
        "tenant_resolve_payload",
        "sim_run_build",
        "sim_get_waterfall",
        "sim_diff_runs",
    }
)

INSTRUCTIONS = """\
autopilot-sim simulates Windows Autopilot builds using READ-ONLY data from the production
Entra/Intune tenant and a disposable local Hyper-V VM. It never writes to the tenant.
Typical flow: tenant_connect -> tenant_list_profiles -> tenant_resolve_payload(profile_id)
-> sim_run_build(payload_id) -> poll sim_get_waterfall(run_id) -> sim_diff_runs(a, b)."""


def build_server(state: AppState) -> FastMCP:
    readonly_guard.validate_allowlist(state.config.scopes)  # fail at startup, not at first login
    mcp = FastMCP("autopilot-sim", instructions=INSTRUCTIONS)
    tenant.register(mcp, state)
    sim.register(mcp, state)
    return mcp


async def registered_tool_names(mcp: FastMCP) -> set[str]:
    if hasattr(mcp, "list_tools"):  # fastmcp 4.x
        return {t.name for t in await mcp.list_tools()}
    return set((await mcp.get_tools()).keys())  # fastmcp 3.x


def main() -> None:
    ap = argparse.ArgumentParser(description="autopilot-sim MCP server")
    ap.add_argument("--config", help="path to sim.toml (default config/sim.toml)")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    cfg = load_config(Path(args.config) if args.config else None)
    if cfg.is_example:
        logging.info("config/sim.toml not found; using sim.example.toml defaults (organizations tenant, "
                     "Graph CLI client; Hyper-V paths unset until Initialize-SimHost.ps1 writes sim.toml)")
    state = AppState.create(cfg)
    mcp = build_server(state)
    # Streamable HTTP, loopback only.
    mcp.run(transport="streamable-http", host=cfg.host, port=cfg.port, path=cfg.path)


if __name__ == "__main__":
    main()
