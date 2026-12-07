import asyncio
import json
from dataclasses import replace

import pytest

from autopilot_sim.config import load_config
from autopilot_sim.server import EXPECTED_TOOLS, build_server, registered_tool_names
from autopilot_sim.state import AppState
from autopilot_sim.telemetry import waterfall
from autopilot_sim.telemetry.db import Telemetry, parse_ts


@pytest.fixture
def tel(tmp_path):
    return Telemetry(tmp_path / "sim_telemetry.db")


def _payload(pid="pl-1"):
    return {"payload_id": pid, "profile": {"id": "p1", "displayName": "Prod UD"}, "apps": [{"id": "a"}],
            "settings_catalog": [], "scripts": []}


def test_schema_tables(tel):
    names = {r["name"] for r in tel.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"payloads", "runs", "spans", "graph_calls", "downloads", "hyperv_lock", "schema_version"} <= names
    assert tel.query("SELECT COUNT(*) n FROM hyperv_lock")[0]["n"] == 1


def test_init_is_idempotent(tmp_path):
    Telemetry(tmp_path / "x.db")
    Telemetry(tmp_path / "x.db")


def test_graph_calls_only_accept_get(tel):
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError):
        tel.add_graph_call(method="POST", path="/x", started_at="2026-01-01T00:00:00Z", duration_ms=1)


def test_powershell_timestamp_parses():
    assert parse_ts("2026-12-07T05:00:00.1234567Z").microsecond == 123456


def test_waterfall_ingest_and_diff(tel, tmp_path):
    tel.save_payload(_payload(), 1200.0)
    for run, install_end in (("run-20261207-050000", "05:03:00"), ("run-20261207-060000", "05:02:00")):
        tel.create_run(run, "pl-1", False, "host")
        tel.add_span(run, "cdn_download", "7-Zip", "2026-12-07T05:00:00Z", "2026-12-07T05:00:10Z", bytes_=1_000_000)
        doc = {"run_id": run, "events": [
            {"source": "host", "phase": "vm_boot", "name": "vm", "start": "2026-12-07T05:00:10.0000000Z",
             "end": "2026-12-07T05:01:00.0000000Z", "status": "ok"},
            {"phase": "app_install", "name": "7-Zip", "start": "2026-12-07T05:01:00.0000000Z",
             "end": f"2026-12-07T{install_end}.0000000Z", "status": "ok", "exit_code": 0},
        ]}
        f = tmp_path / f"{run}.json"
        f.write_text(json.dumps(doc), encoding="utf-8")
        assert waterfall.ingest_guest_events(tel, run, f) == 2

    w = waterfall.build_waterfall(tel, "run-20261207-050000")
    assert w["wall_ms"] == 180_000 and w["phase_totals_ms"]["app_install"] == 120_000
    assert list(w["phase_totals_ms"]) == ["cdn_download", "vm_boot", "app_install"]

    diff = waterfall.diff_runs(tel, "run-20261207-050000", "run-20261207-060000")
    assert diff["wall_delta_ms"] == -60_000
    assert diff["biggest_improvements"][0]["name"] == "7-Zip" and diff["biggest_improvements"][0]["delta_ms"] == -60_000


def test_ingest_rejects_wrong_run(tel, tmp_path):
    tel.save_payload(_payload(), 1.0)
    tel.create_run("run-20261207-050000", "pl-1", False, "h")
    f = tmp_path / "t.json"
    f.write_text(json.dumps({"run_id": "run-other", "events": []}))
    with pytest.raises(ValueError):
        waterfall.ingest_guest_events(tel, "run-20261207-050000", f)


def test_server_exposes_exactly_six_tools(tmp_path):
    cfg = replace(load_config(), db_path=tmp_path / "t.db")
    names = asyncio.run(registered_tool_names(build_server(AppState.create(cfg))))
    assert names == EXPECTED_TOOLS and len(names) == 6


def test_config_defaults_are_loopback_8766():
    cfg = load_config()
    assert (cfg.host, cfg.port, cfg.path) == ("127.0.0.1", 8766, "/mcp")


async def test_lease_blocks_second_holder(tel):
    from autopilot_sim.hyperv.mutex import HyperVBusy, HyperVLease

    lease = HyperVLease(tel)
    async with lease.hold("run-a"):
        assert lease.status()["run_id"] == "run-a"
        with pytest.raises(HyperVBusy):
            async with lease.hold("run-b"):
                pass
    assert lease.status()["run_id"] is None


def test_runner_argv_mirrors_script_params():
    from autopilot_sim.hyperv.runner_bridge import build_argv
    from pathlib import Path
    import re

    cfg = load_config()
    argv = build_argv(cfg.hyperv, "run-20261207-050000", Path("p"), Path("r"))
    script = (Path(__file__).parents[1] / "scripts" / "Invoke-SimBuild.ps1").read_text(encoding="utf-8")
    declared = set(re.findall(r"\[(?:string|int)\]\$(\w+)", script))
    script_args = argv[argv.index("-File") + 2 :]
    passed = {a.lstrip("-") for a in script_args if a.startswith("-") and a[1:2].isupper()}
    assert passed <= declared, passed - declared
