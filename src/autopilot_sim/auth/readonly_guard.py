"""Hard read-only guardrail for everything that talks to Microsoft Graph.

Three checks, all fail-closed:
1. The scope allow-list (config/scopes.json) is exactly the four Read.All scopes.
2. Every token the app receives carries no scope outside that list
   (so a client id with extra ReadWrite consent is refused, not silently used).
3. Every outgoing HTTP request is a GET to graph.microsoft.com.

Do not add exceptions here. If something needs a write, it does not belong in
this tool (see AGENTS.md, "Prime directive").
"""

from __future__ import annotations

import base64
import json
from urllib.parse import urlsplit

EXPECTED_SCOPES = frozenset(
    {
        "DeviceManagementConfiguration.Read.All",
        "DeviceManagementApps.Read.All",
        "DeviceManagementServiceConfig.Read.All",
        "Group.Read.All",
    }
)
# OIDC scopes MSAL always adds; they grant no Graph data access.
OIDC_SCOPES = frozenset({"openid", "profile", "offline_access", "email"})
ALLOWED_HOSTS = frozenset({"graph.microsoft.com"})
ALLOWED_METHODS = frozenset({"GET"})


class ReadOnlyViolation(RuntimeError):
    """Raised whenever something would step outside read-only Graph access."""


def _bare(scope: str) -> str:
    # "https://graph.microsoft.com/Group.Read.All" -> "Group.Read.All"
    return scope.rsplit("/", 1)[-1]


def validate_allowlist(scopes: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    bare = {_bare(s) for s in scopes}
    if bare != EXPECTED_SCOPES:
        extra = sorted(bare - EXPECTED_SCOPES)
        missing = sorted(EXPECTED_SCOPES - bare)
        raise ReadOnlyViolation(
            f"config/scopes.json must list exactly the 4 read-only scopes. extra={extra} missing={missing}"
        )
    for s in bare:
        if not s.endswith(".Read.All") or "Write" in s:
            raise ReadOnlyViolation(f"non read-only scope in allow-list: {s}")
    return tuple(sorted(bare))


def decode_jwt_claims(token: str) -> dict:
    """Decode (NOT verify) a JWT payload. Used only to read the granted scp claim."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception as exc:  # noqa: BLE001
        raise ReadOnlyViolation(f"could not read access token claims: {exc}") from exc


def check_granted_scopes(granted: str | list[str]) -> list[str]:
    """Reject a token if it carries any Graph scope beyond the allow-list."""
    items = granted.split() if isinstance(granted, str) else list(granted)
    bare = {_bare(s) for s in items if s}
    data_scopes = bare - OIDC_SCOPES
    extra = sorted(data_scopes - EXPECTED_SCOPES)
    if extra:
        raise ReadOnlyViolation(
            "token carries scopes beyond the read-only allow-list: "
            f"{extra}. Use a dedicated app registration with only the 4 Read.All scopes consented."
        )
    if roles := [s for s in data_scopes if "Write" in s]:
        raise ReadOnlyViolation(f"write scope on token: {roles}")
    return sorted(data_scopes)


def check_access_token(token: str) -> list[str]:
    claims = decode_jwt_claims(token)
    if claims.get("roles"):
        # app-only tokens carry roles; this tool is delegated-only by design
        raise ReadOnlyViolation(f"application roles present on token: {claims['roles']}")
    return check_granted_scopes(claims.get("scp", ""))


def check_request(method: str, url: str) -> None:
    m = method.upper()
    if m not in ALLOWED_METHODS:
        raise ReadOnlyViolation(f"blocked {m} {url}: Graph access is GET-only")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ReadOnlyViolation(f"blocked request to non-Graph host: {parts.hostname}")
    if parts.path.rstrip("/").endswith("/$batch"):
        raise ReadOnlyViolation("blocked $batch: it can smuggle non-GET operations")
