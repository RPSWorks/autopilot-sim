"""Interactive delegated MSAL login with the read-only scope allow-list.

Tokens never leave this process: they are not logged, not written to SQLite,
and not returned by any MCP tool. The MSAL cache file lives under data/ (git-ignored).
"""

from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass
from pathlib import Path

import msal

from . import readonly_guard as guard


@dataclass
class SignedInAccount:
    username: str
    tenant_id: str
    granted_scopes: list[str]


class GraphAuth:
    def __init__(self, tenant_id: str, client_id: str, scopes: tuple[str, ...], cache_path: Path,
                 strict_scopes: bool = False):
        if not tenant_id or set(tenant_id) <= {"0", "-"}:
            raise ValueError("tenant.tenant_id is empty; use \"organizations\" or your tenant id/domain")
        if tenant_id.lower() in ("common", "consumers"):
            raise ValueError("tenant.tenant_id must be \"organizations\" or a specific tenant (work accounts only)")
        if not client_id or set(client_id) <= {"0", "-"}:
            raise ValueError("tenant.client_id is empty")
        self._strict = strict_scopes
        self._scopes = [f"https://graph.microsoft.com/{s}" for s in guard.validate_allowlist(scopes)]
        self._cache_path = cache_path
        self._cache = msal.SerializableTokenCache()
        if cache_path.exists():
            self._cache.deserialize(cache_path.read_text(encoding="utf-8"))
        self._app = msal.PublicClientApplication(
            client_id,
            authority=f"https://login.microsoftonline.com/{tenant_id}",
            token_cache=self._cache,
        )
        self._lock = threading.Lock()
        self.account: SignedInAccount | None = None

    def _persist(self) -> None:
        if self._cache.has_state_changed:
            self._cache_path.parent.mkdir(parents=True, exist_ok=True)
            self._cache_path.write_text(self._cache.serialize(), encoding="utf-8")

    def _acquire(self, interactive: bool) -> str:
        with self._lock:
            result = None
            accounts = self._app.get_accounts()
            if accounts:
                result = self._app.acquire_token_silent(self._scopes, account=accounts[0])
            if not result and interactive:
                # Opens the system browser on this workstation.
                result = self._app.acquire_token_interactive(scopes=self._scopes, prompt="select_account")
            if not result:
                raise PermissionError("not signed in: call tenant_connect first")
            if "access_token" not in result:
                raise PermissionError(f"{result.get('error')}: {result.get('error_description')}")
            token = result["access_token"]
            # fail closed: missing required scope, any write-capable scope, or (strict) any extra scope
            granted = guard.check_access_token(token, strict=self._strict)
            claims = result.get("id_token_claims") or {}
            self.account = SignedInAccount(
                username=claims.get("preferred_username", "?"),
                tenant_id=claims.get("tid", "?"),
                granted_scopes=granted,
            )
            self._persist()
            return token

    async def login_interactive(self) -> SignedInAccount:
        await asyncio.to_thread(self._acquire, True)
        assert self.account
        return self.account

    async def token(self) -> str:
        return await asyncio.to_thread(self._acquire, False)
