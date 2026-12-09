"""Hard read-only guardrail for everything that talks to Microsoft Graph.

Three checks, all fail-closed:
1. The requested scope list (config/scopes.json) is exactly the four Read.All scopes.
2. Every access token must carry all four, and nothing write-capable. Because the default
   client is the shared Microsoft Graph Command Line Tools app (no custom app registration),
   a token can also carry other scopes consented to that app in the tenant. By default those are
   tolerated only if they are recognizably read-only (`*.Read`, `*.Read.All`, `*.ReadBasic.All`, ...)
   or benign OIDC/User.Read, and are reported by tenant_connect. With strict=True (config
   `tenant.strict_scopes = true`) any scope beyond the 4 + OIDC/User.Read is refused as well.
   Anything write-capable (ReadWrite, AccessAsUser, Send, Manage, unknown) is always refused.
3. Every outgoing HTTP request is a GET to graph.microsoft.com.

Do not add exceptions here. If something needs a write, it does not belong in
this tool (see AGENTS.md, "Prime directive").
"""

from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlsplit

EXPECTED_SCOPES = frozenset(
    {
        "DeviceManagementConfiguration.Read.All",
        "DeviceManagementApps.Read.All",
        "DeviceManagementServiceConfig.Read.All",
        "Group.Read.All",
    }
)
# OIDC scopes MSAL adds, plus User.Read (sign-in profile). No device/app/policy data access.
OIDC_SCOPES = frozenset({"openid", "profile", "offline_access", "email"})
BENIGN_SCOPES = OIDC_SCOPES | {"User.Read"}
# Read-only scope shapes: Group.Read.All, User.ReadBasic.All, Mail.Read, Policy.Read.ConditionalAccess ...
_READ_ONLY = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.(Read|ReadBasic)(\.[A-Za-z0-9-]+)*$")
# Name segments that are never read-only, even if a scope otherwise matches the shape above.
# Matched per dot-segment so "DeviceManagement..." is not mistaken for "Manage".
_WRITE_SEGMENTS = frozenset({"manage", "send", "accessasuser", "impersonation", "privilegedoperations", "migrate"})


def is_write_capable(scope: str) -> bool:
    """True for anything not recognizably read-only. Unknown shapes count as write-capable."""
    bare = _bare(scope)
    if bare in BENIGN_SCOPES:
        return False
    if "write" in bare.lower():
        return True
    if any(seg.lower() in _WRITE_SEGMENTS for seg in bare.split(".")):
        return True
    return not _READ_ONLY.match(bare)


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


def check_granted_scopes(granted: str | list[str], strict: bool = False) -> list[str]:
    """Require the 4 Read.All scopes; refuse any write-capable scope (and, if strict, any extra
    read scope). Returns the granted Graph scopes."""
    items = granted.split() if isinstance(granted, str) else list(granted)
    bare = {_bare(s) for s in items if s}
    writes = sorted(s for s in bare if is_write_capable(s))
    if writes:
        raise ReadOnlyViolation(
            f"token carries write-capable scopes {writes}; refusing to use it. These are consented to the "
            "client app in your tenant. Ask an admin to remove them from that app's consent, or set a "
            "client_id in config/sim.toml whose consent is read-only."
        )
    if strict and (extra := sorted(bare - EXPECTED_SCOPES - BENIGN_SCOPES)):
        raise ReadOnlyViolation(
            f"strict_scopes: token carries read scopes beyond the 4 required: {extra}. "
            "Set tenant.strict_scopes = false to tolerate read-only extras."
        )
    missing = sorted(EXPECTED_SCOPES - bare)
    if missing:
        raise ReadOnlyViolation(f"token is missing required read scopes {missing} (not consented for this client)")
    return sorted(bare - OIDC_SCOPES)


def extra_read_scopes(granted: list[str]) -> list[str]:
    """Read-only scopes on the token beyond the 4 required and User.Read (informational)."""
    return sorted(set(granted) - EXPECTED_SCOPES - BENIGN_SCOPES)


def check_access_token(token: str, strict: bool = False) -> list[str]:
    claims = decode_jwt_claims(token)
    if claims.get("roles"):
        # app-only tokens carry roles; this tool is delegated-only by design
        raise ReadOnlyViolation(f"application roles present on token: {claims['roles']}")
    return check_granted_scopes(claims.get("scp", ""), strict=strict)


def check_request(method: str, url: str) -> None:
    m = method.upper()
    if m not in ALLOWED_METHODS:
        raise ReadOnlyViolation(f"blocked {m} {url}: Graph access is GET-only")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ReadOnlyViolation(f"blocked request to non-Graph host: {parts.hostname}")
    if parts.path.rstrip("/").lower().endswith("/$batch"):
        raise ReadOnlyViolation("blocked $batch: it can smuggle non-GET operations")
