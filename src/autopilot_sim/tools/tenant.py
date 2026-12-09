"""MCP tools: tenant_connect, tenant_list_profiles, tenant_resolve_payload (all read-only)."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

from ..auth import readonly_guard
from ..auth.msal_client import GraphAuth
from ..graph import resolvers
from ..graph.client import GraphClient
from ..state import AppState


def _summary(payload: dict) -> dict:
    return {
        "payload_id": payload["payload_id"],
        "profile": payload["profile"].get("displayName"),
        "target_groups": [g.get("displayName") for g in payload.get("groups", [])],
        "esp": (payload.get("esp") or {}).get("displayName"),
        "apps": [
            {
                "id": a["id"],
                "name": a["displayName"],
                "esp_blocking": a.get("esp_blocking"),
                "size_mb": round((a.get("size") or 0) / 1_048_576, 1),
                "rule_count": len(a.get("rules", [])),
            }
            for a in payload.get("apps", [])
        ],
        "settings_catalog": [{"name": p["name"], "settings": p["settingCount"]} for p in payload.get("settings_catalog", [])],
        "scripts": [{"name": s["displayName"], "runAs": s.get("runAsAccount")} for s in payload.get("scripts", [])],
        "not_modelled": payload.get("not_modelled", []),
    }


def register(mcp: FastMCP, state: AppState) -> None:
    @mcp.tool
    async def tenant_connect() -> dict:
        """Sign in interactively (system browser) with the 4 read-only Graph scopes, using the
        Microsoft Graph Command Line Tools public client by default (no app registration).
        Refuses any token that carries a write-capable scope or lacks one of the 4."""
        cfg = state.config
        if state.auth is None:
            state.auth = GraphAuth(cfg.tenant_id, cfg.client_id, cfg.scopes, cfg.token_cache, cfg.strict_scopes)
        account = await state.auth.login_interactive()
        if state.graph is None:
            state.graph = GraphClient(state.auth.token, state.tel, cfg.graph_version)
        return {
            "signed_in_as": account.username,
            "tenant_id": account.tenant_id,
            "granted_scopes": account.granted_scopes,
            "extra_read_scopes": readonly_guard.extra_read_scopes(account.granted_scopes),
            "read_only_guard": "passed",
        }

    @mcp.tool
    async def tenant_list_profiles() -> dict:
        """List Windows Autopilot deployment profiles and ESP configurations, with their assigned group ids."""
        return await resolvers.list_profiles(state.require_graph())

    @mcp.tool
    async def tenant_resolve_payload(
        profile_id: Annotated[str, Field(description="Autopilot deployment profile id from tenant_list_profiles")],
        extra_group_ids: Annotated[
            list[str] | None, Field(description="Extra Entra group ids the simulated device should count as a member of")
        ] = None,
    ) -> dict:
        """Resolve everything a device on this profile would receive (Win32 apps, Settings Catalog,
        platform scripts, ESP), time every Graph call, and save it as a payload for sim_run_build."""
        payload, graph_ms = await resolvers.resolve_payload(state.require_graph(), profile_id, extra_group_ids)
        state.tel.save_payload(payload, graph_ms)
        calls = state.tel.query(
            "SELECT COUNT(*) n, ROUND(AVG(duration_ms),1) avg_ms, ROUND(MAX(duration_ms),1) max_ms, "
            "SUM(status_code = 429) throttled FROM graph_calls WHERE payload_id = ?",
            (payload["payload_id"],),
        )[0]
        return {**_summary(payload), "graph": {"total_ms": round(graph_ms, 1), **calls}}
