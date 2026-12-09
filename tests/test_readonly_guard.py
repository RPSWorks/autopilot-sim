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


def test_token_missing_a_required_scope_is_refused():
    with pytest.raises(g.ReadOnlyViolation, match="missing"):
        g.check_access_token(_jwt({"scp": "Group.Read.All User.Read openid"}))


def test_graph_cli_style_token_with_benign_and_extra_read_scopes_passes():
    # Typical shared-client token: required 4 + User.Read + OIDC + other read-only consents.
    scp = " ".join([*g.EXPECTED_SCOPES, "User.Read", "openid", "profile", "email", "offline_access",
                    "Directory.Read.All", "User.ReadBasic.All", "Policy.Read.ConditionalAccess"])
    granted = g.check_access_token(_jwt({"scp": scp}))
    assert "User.Read" in granted and "openid" not in granted
    assert g.extra_read_scopes(granted) == ["Directory.Read.All", "Policy.Read.ConditionalAccess", "User.ReadBasic.All"]


@pytest.mark.parametrize(
    "bad",
    [
        "DeviceManagementManagedDevices.ReadWrite.All",
        "DeviceManagementManagedDevices.PrivilegedOperations.All",
        "Directory.AccessAsUser.All",
        "Mail.Send",
        "Sites.Manage.All",
        "user_impersonation",
        "TeamsTab.ReadWriteSelfForChat",
        "SomethingUnknown.All",
    ],
)
def test_write_capable_or_unknown_scope_on_token_is_refused(bad):
    scp = " ".join([*g.EXPECTED_SCOPES, "User.Read", "openid", bad])
    with pytest.raises(g.ReadOnlyViolation, match="write-capable"):
        g.check_access_token(_jwt({"scp": scp}))


@pytest.mark.parametrize("ok", [*g.EXPECTED_SCOPES, "User.Read", "openid", "DeviceManagementRBAC.Read.All"])
def test_device_management_read_scopes_are_not_mistaken_for_manage(ok):
    assert not g.is_write_capable(ok)


def test_defaults_are_organizations_and_graph_cli_client(tmp_path):
    from autopilot_sim.config import GRAPH_CLI_CLIENT_ID, load_config

    cfg = load_config(tmp_path / "missing.toml")  # falls back to sim.example.toml
    assert cfg.tenant_id == "organizations"
    assert cfg.client_id == GRAPH_CLI_CLIENT_ID == "14d82eec-204b-4c2f-b7e8-296a70dab67e"
    empty = tmp_path / "empty.toml"
    empty.write_text("[tenant]\n")
    cfg = load_config(empty)
    assert (cfg.tenant_id, cfg.client_id) == ("organizations", GRAPH_CLI_CLIENT_ID)


def test_graph_auth_rejects_common_tenant(tmp_path):
    from autopilot_sim.auth.msal_client import GraphAuth
    from autopilot_sim.config import GRAPH_CLI_CLIENT_ID

    with pytest.raises(ValueError):
        GraphAuth("common", GRAPH_CLI_CLIENT_ID, tuple(g.EXPECTED_SCOPES), tmp_path / "c.bin")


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


def test_strict_mode_refuses_extra_read_scopes():
    scp = " ".join([*g.EXPECTED_SCOPES, "User.Read", "openid", "Directory.Read.All"])
    assert "Directory.Read.All" in g.check_access_token(_jwt({"scp": scp}))
    with pytest.raises(g.ReadOnlyViolation, match="strict_scopes"):
        g.check_access_token(_jwt({"scp": scp}), strict=True)
    # strict still accepts the 4 + OIDC/User.Read
    g.check_access_token(_jwt({"scp": " ".join([*g.EXPECTED_SCOPES, "User.Read", "openid"])}), strict=True)


def test_batch_blocked_case_insensitive():
    with pytest.raises(g.ReadOnlyViolation):
        g.check_request("GET", "https://graph.microsoft.com/v1.0/$BATCH")
