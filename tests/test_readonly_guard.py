import base64
import json

import pytest

from autopilot_sim.auth import readonly_guard as g
from autopilot_sim.config import load_scopes


def _jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'none'})}.{enc(claims)}.sig"


def test_repo_allowlist_is_exactly_the_four_read_scopes():
    assert set(g.validate_allowlist(load_scopes())) == g.EXPECTED_SCOPES


@pytest.mark.parametrize(
    "scopes",
    [
        [*g.EXPECTED_SCOPES, "DeviceManagementManagedDevices.ReadWrite.All"],
        list(g.EXPECTED_SCOPES)[:3],
        [*list(g.EXPECTED_SCOPES)[:3], "Group.ReadWrite.All"],
    ],
)
def test_allowlist_rejects_changes(scopes):
    with pytest.raises(g.ReadOnlyViolation):
        g.validate_allowlist(scopes)


def test_token_with_only_read_scopes_passes():
    scp = " ".join([*g.EXPECTED_SCOPES, "openid", "profile"])
    assert set(g.check_access_token(_jwt({"scp": scp}))) == g.EXPECTED_SCOPES


def test_token_with_extra_write_scope_is_refused():
    scp = " ".join([*g.EXPECTED_SCOPES, "DeviceManagementServiceConfig.ReadWrite.All"])
    with pytest.raises(g.ReadOnlyViolation):
        g.check_access_token(_jwt({"scp": scp}))


def test_token_with_extra_read_scope_is_refused_too():
    with pytest.raises(g.ReadOnlyViolation):
        g.check_access_token(_jwt({"scp": "Group.Read.All User.Read.All"}))


def test_app_only_token_is_refused():
    with pytest.raises(g.ReadOnlyViolation):
        g.check_access_token(_jwt({"roles": ["DeviceManagementApps.Read.All"]}))


@pytest.mark.parametrize("method", ["POST", "PATCH", "PUT", "DELETE", "post"])
def test_non_get_requests_blocked(method):
    with pytest.raises(g.ReadOnlyViolation):
        g.check_request(method, "https://graph.microsoft.com/beta/deviceManagement/windowsAutopilotDeviceIdentities")


def test_non_graph_host_blocked():
    with pytest.raises(g.ReadOnlyViolation):
        g.check_request("GET", "https://evil.example.com/beta/groups")


def test_batch_blocked_even_for_get():
    with pytest.raises(g.ReadOnlyViolation):
        g.check_request("GET", "https://graph.microsoft.com/v1.0/$batch")


def test_plain_get_allowed():
    g.check_request("GET", "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps?$top=1")


def test_graph_client_has_no_write_methods():
    from autopilot_sim.graph.client import GraphClient

    for name in ("post", "patch", "put", "delete"):
        assert not hasattr(GraphClient, name)


async def test_httpx_hook_blocks_direct_post():
    import httpx

    from autopilot_sim.graph.client import _guard_hook

    with pytest.raises(g.ReadOnlyViolation):
        await _guard_hook(httpx.Request("POST", "https://graph.microsoft.com/beta/groups"))
