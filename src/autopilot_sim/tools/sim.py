"""MCP tools: sim_run_build, sim_get_waterfall, sim_diff_runs."""

from __future__ import annotations

import base64
import json
import platform
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

from ..graph import resolvers
from ..hyperv import runner_bridge
from ..hyperv.mutex import HyperVBusy
from ..intunewin import decryptor, detection, downloader
from ..state import AppState
from ..telemetry import waterfall
from ..telemetry.db import utcnow


def _new_run_id(state: AppState) -> str:
    base = f"run-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}"
    run_id, n = base, 1
    while state.tel.get_run(run_id) or (state.config.runs_dir / run_id).exists():
        n += 1
        run_id = f"{base}-{n}"
    return run_id


async def _stage_apps(state: AppState, run_id: str, payload: dict, payload_dir: Path) -> list[dict]:
    tel, cfg = state.tel, state.config
    entries = []
    try:
        cdn_cache = downloader.load_cdn_cache(cfg.cdn_cache)
    except ValueError as exc:  # unreadable cache file: record it and fall back to package sources
        now = utcnow()
        tel.add_span(run_id, "cdn_download", "cdn_cache.json", now, now, status="skipped", detail={"reason": str(exc)})
        cdn_cache = {}
    # ESP-blocking apps first, as the device-setup phase of ESP would.
    for app in sorted(payload.get("apps", []), key=lambda a: not a.get("esp_blocking")):
        name = app.get("displayName") or app["id"]
        entry = {
            "id": app["id"],
            "name": name,
            "esp_blocking": app.get("esp_blocking", False),
            "install_command": app.get("installCommandLine"),
            "run_as": (app.get("installExperience") or {}).get("runAsAccount", "system"),
            "max_run_minutes": (app.get("installExperience") or {}).get("maxRunTimeInMinutes", 60),
            "return_codes": app.get("returnCodes", []),
            "rules": detection.build_rule_spec(app),
            "content_dir": None,
        }
        notes: list[str] = []
        sources = downloader.candidate_sources(app, cdn_cache, cfg.intunewin_sources, notes)
        work = cfg.payload_cache / app["id"]
        dl_start = utcnow()
        try:
            src, dl, fallthrough = await downloader.fetch_first(sources, work / "download")
        except downloader.ContentUnavailable as exc:
            # No crash on a null/403 azureStorageUri or a missing package: record and move on.
            tel.add_span(run_id, "cdn_download", name, dl_start, utcnow(), status="skipped",
                         detail={"reason": str(exc), "source_notes": notes or None})
            entries.append(entry)
            continue
        tel.add_span(run_id, "cdn_download", name, dl_start, utcnow(), bytes_=dl.bytes, detail={
            "source": src.kind, "host": dl.source_host, "mbps": dl.mbps, "ttfb_ms": dl.ttfb_ms,
            "fell_through": (notes + fallthrough) or None})
        tel.add_download(
            run_id=run_id, app_id=app["id"], app_name=name, source_kind=dl.source_kind, source_host=dl.source_host,
            bytes=dl.bytes, ttfb_ms=dl.ttfb_ms, duration_ms=dl.duration_ms, mbps=dl.mbps, sha256=dl.sha256,
            cache_hit=int(dl.cache_hit),
        )
        decrypted = False
        try:
            with tel.span(run_id, "decrypt", name) as sp:
                if src.encrypted_inner:  # raw CDN file + cached keys
                    assert src.keys is not None
                    enc_path, keys, setup_file = dl.path, src.keys, None
                else:  # outer .intunewin: keys are in its Detection.xml
                    meta, enc_path = decryptor.open_package(dl.path, work / "inner")
                    keys, setup_file = meta.encryption, meta.setup_file
                res = decryptor.decrypt_file(enc_path, work / "plain" / "content.zip", keys)
                app_dir = payload_dir / "apps" / app["id"]
                files = decryptor.extract_contents(res.plaintext_path, app_dir)
                sp["bytes_"] = res.bytes_out
                sp["detail"] = {
                    "hmac_ms": round(res.hmac_ms, 1), "aes_ms": round(res.decrypt_ms, 1),
                    "hmac_verified": res.hmac_verified, "digest_verified": res.digest_verified,
                    "files": files, "setup_file": setup_file,
                }
            decrypted = True
        except Exception:  # noqa: BLE001 - span already recorded as failed; keep staging other apps
            pass
        for sub in ("inner", "plain", "download"):  # decrypted bytes stay only in the run's payload dir
            shutil.rmtree(work / sub, ignore_errors=True)
        if decrypted:
            entry["content_dir"] = f"apps/{app['id']}"
        entries.append(entry)
    return entries


def _stage_scripts(payload: dict, payload_dir: Path) -> list[dict]:
    out = []
    d = payload_dir / "scripts"
    d.mkdir(parents=True, exist_ok=True)
    for s in payload.get("scripts", []):
        body = base64.b64decode(s["scriptContent"]) if s.get("scriptContent") else b""
        (d / f"{s['id']}.ps1").write_bytes(body)
        out.append({
            "id": s["id"], "name": s.get("displayName"), "file": f"scripts/{s['id']}.ps1",
            "run_as": s.get("runAsAccount", "system"), "run_as_32bit": bool(s.get("runAs32Bit")),
            "enforce_signature_check": bool(s.get("enforceSignatureCheck")),
        })
    return out


def _stage_settings(payload: dict, payload_dir: Path) -> list[dict]:
    out = []
    d = payload_dir / "settings"
    d.mkdir(parents=True, exist_ok=True)
    for p in payload.get("settings_catalog", []):
        (d / f"{p['id']}.json").write_text(json.dumps(p, indent=1), encoding="utf-8")
        out.append({"id": p["id"], "name": p.get("name"), "file": f"settings/{p['id']}.json",
                    "setting_count": p.get("settingCount")})
    return out


async def _execute(state: AppState, run_id: str, payload: dict, dry_run: bool, re_resolve: bool) -> None:
    tel, cfg = state.tel, state.config
    run_dir = cfg.runs_dir / run_id
    payload_dir = run_dir / "payload"
    tel.update_run(run_id, status="running", started_at=utcnow())
    status, error, exit_code = "failed", None, None
    try:
        if re_resolve:
            g = state.require_graph()
            g.context["run_id"] = run_id
            try:
                with tel.span(run_id, "graph_resolve", payload["profile"].get("displayName") or "profile"):
                    payload, graph_ms = await resolvers.resolve_payload(
                        g, payload["profile"]["id"], payload.get("target_group_ids"))
                tel.save_payload(payload, graph_ms)
                tel.update_run(run_id, payload_id=payload["payload_id"])
            finally:
                g.context["run_id"] = None

        payload_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "run_id": run_id,
            "payload_id": payload["payload_id"],
            "profile": payload["profile"].get("displayName"),
            # ASSUMPTION: order inside the guest is settings_catalog -> scripts -> apps, sequential.
            # Real IME interleaves; adjust once we have reference timings from a real device.
            "settings_catalog": _stage_settings(payload, payload_dir),
            "scripts": _stage_scripts(payload, payload_dir),
            "apps": await _stage_apps(state, run_id, payload, payload_dir),
        }
        (payload_dir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")

        if dry_run:
            status = "succeeded"
            return

        async with state.lease.hold(run_id):
            res = await runner_bridge.run_build(cfg.hyperv, run_id, payload_dir, run_dir)
        exit_code = res.exit_code
        if res.telemetry_path.exists():
            waterfall.ingest_guest_events(tel, run_id, res.telemetry_path)
        status = {runner_bridge.EXIT_OK: "succeeded", runner_bridge.EXIT_BUSY: "busy"}.get(exit_code, "failed")
        if exit_code == runner_bridge.EXIT_HOST_NOT_READY:
            error = f"host not ready, see {res.log_path}"
        elif status == "failed":
            error = f"runner exit {exit_code}, see {res.log_path}"
    except HyperVBusy as exc:
        status, error = "busy", str(exc)
    except Exception as exc:  # noqa: BLE001 - recorded on the run, never swallowed silently
        status, error = "failed", f"{type(exc).__name__}: {exc}"
    finally:
        tel.update_run(run_id, status=status, error=error, runner_exit=exit_code, finished_at=utcnow())


def register(mcp: FastMCP, state: AppState) -> None:
    @mcp.tool
    async def sim_run_build(
        payload_id: Annotated[str, Field(description="payload_id returned by tenant_resolve_payload")],
        dry_run: Annotated[bool, Field(description="Host phases only (download, decrypt, staging); no VM")] = False,
        re_resolve: Annotated[bool, Field(description="Re-read the tenant now and time Graph as part of this run")] = False,
        notes: Annotated[str, Field(description="Free text stored on the run")] = "",
    ) -> dict:
        """Start a simulated Autopilot build in a throwaway Hyper-V differencing-disk VM.
        Returns immediately with a run_id; poll sim_get_waterfall for progress and results."""
        payload = state.tel.get_payload(payload_id)
        if not payload:
            raise ValueError(f"unknown payload_id {payload_id}")
        if not dry_run:
            lease = state.lease.status()
            if lease["server_locked"] or lease["named_mutex_held"]:
                return {"status": "busy", "hyperv_lock": lease}
            hv = state.config.hyperv
            if not hv.base_vhdx or not hv.work_dir:
                raise ValueError("[hyperv] base_vhdx and work_dir must be set in config/sim.toml")
        run_id = _new_run_id(state)
        state.tel.create_run(run_id, payload_id, dry_run, platform.node(), notes)
        state.spawn(_execute(state, run_id, payload, dry_run, re_resolve))
        return {"run_id": run_id, "status": "queued", "dry_run": dry_run,
                "run_dir": str(state.config.runs_dir / run_id)}

    @mcp.tool
    async def sim_get_waterfall(
        run_id: Annotated[str, Field(description="run_id from sim_run_build")],
        include_spans: Annotated[bool, Field(description="Include every span, not just totals and the slowest 5")] = True,
    ) -> dict:
        """Timing waterfall for a run: status, wall time, per-phase totals, slowest steps, failures, downloads."""
        w = waterfall.build_waterfall(state.tel, run_id)
        if not include_spans:
            w.pop("spans")
        w["hyperv_lock"] = state.lease.status()
        return w

    @mcp.tool
    async def sim_diff_runs(
        base_run_id: Annotated[str, Field(description="The reference run")],
        compare_run_id: Annotated[str, Field(description="The run to compare against the reference")],
    ) -> dict:
        """Compare two runs step by step: per-phase deltas, biggest regressions and improvements."""
        return waterfall.diff_runs(state.tel, base_run_id, compare_run_id)
