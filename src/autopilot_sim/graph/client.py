"""GET-only Microsoft Graph client that times every call into graph_calls.

There is deliberately no post/patch/put/delete method. The httpx request hook
re-checks every outgoing request with readonly_guard, so a future edit that
calls the underlying httpx client directly still cannot write.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, AsyncIterator, Awaitable, Callable
from urllib.parse import urlsplit

import httpx

from ..auth import readonly_guard as guard
from ..telemetry.db import Telemetry, utcnow

GRAPH_ROOT = "https://graph.microsoft.com"


async def _guard_hook(request: httpx.Request) -> None:
    guard.check_request(request.method, str(request.url))


class GraphClient:
    def __init__(self, token_provider: Callable[[], Awaitable[str]], tel: Telemetry, version: str = "beta"):
        self._token = token_provider
        self._tel = tel
        self._base = f"{GRAPH_ROOT}/{version}"
        self._http = httpx.AsyncClient(
            timeout=httpx.Timeout(60.0, connect=15.0),
            event_hooks={"request": [_guard_hook]},
            headers={"ConsistencyLevel": "eventual"},
        )
        self.context: dict[str, str | None] = {"payload_id": None, "run_id": None}

    async def aclose(self) -> None:
        await self._http.aclose()

    def _url(self, path_or_url: str) -> str:
        return path_or_url if path_or_url.startswith("https://") else f"{self._base}/{path_or_url.lstrip('/')}"

    async def get(self, path_or_url: str, params: dict[str, Any] | None = None, *, _attempt: int = 0) -> dict:
        url = self._url(path_or_url)
        token = await self._token()
        started = utcnow()
        t0 = time.perf_counter()
        resp = await self._http.get(url, params=params, headers={"Authorization": f"Bearer {token}"})
        ms = (time.perf_counter() - t0) * 1000
        self._tel.add_graph_call(
            payload_id=self.context["payload_id"],
            run_id=self.context["run_id"],
            method="GET",
            path=urlsplit(url).path,
            status_code=resp.status_code,
            started_at=started,
            duration_ms=ms,
            bytes=len(resp.content),
            request_id=resp.headers.get("request-id"),
        )
        if resp.status_code in (429, 503, 504) and _attempt < 4:
            # Throttling is part of real-world latency: it is recorded above, then retried.
            await asyncio.sleep(float(resp.headers.get("Retry-After", 2 ** _attempt)))
            return await self.get(path_or_url, params, _attempt=_attempt + 1)
        resp.raise_for_status()
        return resp.json()

    async def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict]:
        return [item async for item in self.iter_all(path, params)]

    async def iter_all(self, path: str, params: dict[str, Any] | None = None) -> AsyncIterator[dict]:
        page = await self.get(path, params)
        while True:
            for item in page.get("value", []):
                yield item
            nxt = page.get("@odata.nextLink")
            if not nxt:
                return
            page = await self.get(nxt)
