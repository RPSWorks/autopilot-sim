"""Process-wide state shared by the MCP tools."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .auth.msal_client import GraphAuth
from .config import SimConfig
from .graph.client import GraphClient
from .hyperv.mutex import HyperVLease
from .telemetry.db import Telemetry


@dataclass
class AppState:
    config: SimConfig
    tel: Telemetry
    lease: HyperVLease
    auth: GraphAuth | None = None
    graph: GraphClient | None = None
    tasks: set[asyncio.Task] = field(default_factory=set)

    @classmethod
    def create(cls, config: SimConfig) -> "AppState":
        tel = Telemetry(config.db_path)
        return cls(config=config, tel=tel, lease=HyperVLease(tel))

    def require_graph(self) -> GraphClient:
        if not self.graph:
            raise PermissionError("not connected: call tenant_connect first")
        return self.graph

    def spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task
