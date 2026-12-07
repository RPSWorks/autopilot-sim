"""SQLite access for sim_telemetry.db. Small, synchronous, one connection per call site."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_ts(ts: str) -> datetime:
    """Parse ISO-8601 from Python or PowerShell ('o' format has 7 fractional digits)."""
    s = ts.strip().replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        frac = "".join(ch for ch in rest if ch.isdigit())
        tz = rest[len(frac):]
        s = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))


@contextmanager
def connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
    finally:
        conn.close()


class Telemetry:
    """Thin helper the tools use. Every write is its own autocommit statement."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        init_db(db_path)

    # ---- generic -------------------------------------------------------
    def execute(self, sql: str, params: tuple | dict = ()) -> int:
        with connect(self.db_path) as c:
            return c.execute(sql, params).lastrowid or 0

    def query(self, sql: str, params: tuple | dict = ()) -> list[dict[str, Any]]:
        with connect(self.db_path) as c:
            return [dict(r) for r in c.execute(sql, params).fetchall()]

    # ---- payloads ------------------------------------------------------
    def save_payload(self, payload: dict, graph_ms: float) -> None:
        self.execute(
            """INSERT INTO payloads (payload_id, profile_id, profile_name, target_group_ids, resolved_at,
                                     graph_ms, app_count, policy_count, script_count, payload_json)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                payload["payload_id"],
                payload["profile"]["id"],
                payload["profile"].get("displayName"),
                json.dumps(payload.get("target_group_ids", [])),
                utcnow(),
                graph_ms,
                len(payload.get("apps", [])),
                len(payload.get("settings_catalog", [])),
                len(payload.get("scripts", [])),
                json.dumps(payload),
            ),
        )

    def get_payload(self, payload_id: str) -> dict | None:
        rows = self.query("SELECT payload_json FROM payloads WHERE payload_id = ?", (payload_id,))
        return json.loads(rows[0]["payload_json"]) if rows else None

    # ---- runs ----------------------------------------------------------
    def create_run(self, run_id: str, payload_id: str, dry_run: bool, host: str, notes: str = "") -> None:
        self.execute(
            "INSERT INTO runs (run_id, payload_id, status, dry_run, created_at, host, notes) VALUES (?,?,?,?,?,?,?)",
            (run_id, payload_id, "queued", int(dry_run), utcnow(), host, notes),
        )

    def update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = :{k}" for k in fields)
        self.execute(f"UPDATE runs SET {cols} WHERE run_id = :run_id", {**fields, "run_id": run_id})

    def get_run(self, run_id: str) -> dict | None:
        rows = self.query("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        return rows[0] if rows else None

    # ---- spans ---------------------------------------------------------
    def add_span(
        self,
        run_id: str,
        phase: str,
        name: str,
        started_at: str,
        ended_at: str | None,
        *,
        source: str = "host",
        status: str = "ok",
        bytes_: int | None = None,
        exit_code: int | None = None,
        detail: dict | None = None,
    ) -> int:
        duration = None
        if ended_at:
            duration = (parse_ts(ended_at) - parse_ts(started_at)).total_seconds() * 1000
        return self.execute(
            """INSERT INTO spans (run_id, source, phase, name, started_at, ended_at, duration_ms,
                                  status, bytes, exit_code, detail_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, source, phase, name, started_at, ended_at, duration, status, bytes_, exit_code,
             json.dumps(detail) if detail else None),
        )

    @contextmanager
    def span(self, run_id: str, phase: str, name: str, **kw: Any) -> Iterator[dict]:
        """Time a host-side block. Put extra fields into the yielded dict (bytes_, detail, status)."""
        extra: dict[str, Any] = {}
        start = utcnow()
        try:
            yield extra
        except Exception as exc:
            extra.setdefault("detail", {})["error"] = str(exc)
            extra["status"] = "failed"
            raise
        finally:
            self.add_span(run_id, phase, name, start, utcnow(), **{**kw, **extra})

    # ---- graph calls / downloads ----------------------------------------
    def add_graph_call(self, **row: Any) -> None:
        cols = ", ".join(row)
        self.execute(f"INSERT INTO graph_calls ({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))

    def add_download(self, **row: Any) -> None:
        cols = ", ".join(row)
        self.execute(f"INSERT INTO downloads ({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
