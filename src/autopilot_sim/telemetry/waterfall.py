"""Waterfall views, guest telemetry ingest, and run-to-run diffs."""

from __future__ import annotations

import json
from pathlib import Path

from .db import Telemetry, parse_ts

PHASE_ORDER = [
    "graph_resolve",
    "cdn_download",
    "decrypt",
    "vm_provision",
    "vm_boot",
    "payload_copy",
    "guest_preflight",
    "settings_catalog",
    "script_exec",
    "app_install",
    "detection_eval",
    "vm_teardown",
]


def ingest_guest_events(tel: Telemetry, run_id: str, telemetry_json: Path) -> int:
    """Load telemetry.json written by Get-SimTelemetry.ps1 (contract in AGENTS.md)."""
    doc = json.loads(telemetry_json.read_text(encoding="utf-8-sig"))
    if doc.get("run_id") != run_id:
        raise ValueError(f"telemetry.json is for {doc.get('run_id')!r}, expected {run_id!r}")
    n = 0
    for ev in doc.get("events", []):
        tel.add_span(
            run_id,
            ev["phase"],
            ev.get("name", ev["phase"]),
            ev["start"],
            ev.get("end"),
            source=ev.get("source", "guest"),
            status=ev.get("status", "ok"),
            exit_code=ev.get("exit_code"),
            bytes_=ev.get("bytes"),
            detail=ev.get("detail"),
        )
        n += 1
    return n


def build_waterfall(tel: Telemetry, run_id: str) -> dict:
    run = tel.get_run(run_id)
    if not run:
        raise KeyError(f"unknown run_id {run_id}")
    spans = tel.query("SELECT * FROM spans WHERE run_id = ? ORDER BY started_at, span_id", (run_id,))
    t0 = parse_ts(spans[0]["started_at"]) if spans else None
    rows = []
    for s in spans:
        start = parse_ts(s["started_at"])
        rows.append(
            {
                "phase": s["phase"],
                "name": s["name"],
                "source": s["source"],
                "status": s["status"],
                "offset_ms": round((start - t0).total_seconds() * 1000, 1) if t0 else 0.0,
                "duration_ms": round(s["duration_ms"], 1) if s["duration_ms"] is not None else None,
                "bytes": s["bytes"],
                "exit_code": s["exit_code"],
                "detail": json.loads(s["detail_json"]) if s["detail_json"] else None,
            }
        )
    phase_totals: dict[str, float] = {}
    for r in rows:
        phase_totals[r["phase"]] = phase_totals.get(r["phase"], 0.0) + (r["duration_ms"] or 0.0)
    ordered = {p: round(phase_totals[p], 1) for p in PHASE_ORDER if p in phase_totals}
    ordered.update({p: round(v, 1) for p, v in phase_totals.items() if p not in ordered})

    wall_ms = None
    ends = [parse_ts(s["ended_at"]) for s in spans if s["ended_at"]]
    if t0 and ends:
        wall_ms = round((max(ends) - t0).total_seconds() * 1000, 1)

    downloads = tel.query(
        "SELECT app_name, source_kind, source_host, bytes, ttfb_ms, duration_ms, mbps, cache_hit "
        "FROM downloads WHERE run_id = ? ORDER BY download_id",
        (run_id,),
    )
    return {
        "run": run,
        "wall_ms": wall_ms,
        "phase_totals_ms": ordered,
        "slowest": sorted(rows, key=lambda r: r["duration_ms"] or 0, reverse=True)[:5],
        "failures": [r for r in rows if r["status"] == "failed"],
        "downloads": downloads,
        "spans": rows,
    }


def diff_runs(tel: Telemetry, base_run_id: str, compare_run_id: str) -> dict:
    a = build_waterfall(tel, base_run_id)
    b = build_waterfall(tel, compare_run_id)

    def by_key(w: dict) -> dict[tuple[str, str], float]:
        out: dict[tuple[str, str], float] = {}
        for s in w["spans"]:
            k = (s["phase"], s["name"])
            out[k] = out.get(k, 0.0) + (s["duration_ms"] or 0.0)
        return out

    ka, kb = by_key(a), by_key(b)
    steps = []
    for k in sorted(set(ka) | set(kb), key=lambda k: (PHASE_ORDER.index(k[0]) if k[0] in PHASE_ORDER else 99, k[1])):
        da, db_ = ka.get(k), kb.get(k)
        delta = (db_ or 0.0) - (da or 0.0)
        steps.append(
            {
                "phase": k[0],
                "name": k[1],
                "base_ms": None if da is None else round(da, 1),
                "compare_ms": None if db_ is None else round(db_, 1),
                "delta_ms": round(delta, 1),
                "delta_pct": round(delta / da * 100, 1) if da else None,
                "only_in": "base" if db_ is None else "compare" if da is None else None,
            }
        )
    phases = {}
    for p in set(a["phase_totals_ms"]) | set(b["phase_totals_ms"]):
        pa, pb = a["phase_totals_ms"].get(p, 0.0), b["phase_totals_ms"].get(p, 0.0)
        phases[p] = {"base_ms": pa, "compare_ms": pb, "delta_ms": round(pb - pa, 1)}
    return {
        "base": {"run_id": base_run_id, "wall_ms": a["wall_ms"], "status": a["run"]["status"]},
        "compare": {"run_id": compare_run_id, "wall_ms": b["wall_ms"], "status": b["run"]["status"]},
        "wall_delta_ms": (round(b["wall_ms"] - a["wall_ms"], 1) if a["wall_ms"] and b["wall_ms"] else None),
        "phases": dict(sorted(phases.items(), key=lambda kv: PHASE_ORDER.index(kv[0]) if kv[0] in PHASE_ORDER else 99)),
        "biggest_regressions": sorted(steps, key=lambda s: s["delta_ms"], reverse=True)[:5],
        "biggest_improvements": sorted(steps, key=lambda s: s["delta_ms"])[:5],
        "steps": steps,
    }
