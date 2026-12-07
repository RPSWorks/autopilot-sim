"""Resolve what a device would receive during an Autopilot build, using GET-only Graph reads.

The model is intentionally simple and assignment-based:
  payload = Autopilot profile
          + ESP (enrollment completion page) configs that target the same groups
          + Win32 apps / Settings Catalog policies / platform scripts whose
            assignments include those groups or "All devices", minus exclusions.

ASSUMPTION: the simulated device is a member of exactly the groups the Autopilot
profile is assigned to (plus any extra target_group_ids passed in). Dynamic
group rules, assignment filters and user-targeted content are not evaluated yet.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from datetime import datetime, timezone

from .client import GraphClient

ALL_DEVICES = "#microsoft.graph.allDevicesAssignmentTarget"
GROUP = "#microsoft.graph.groupAssignmentTarget"
EXCLUDE = "#microsoft.graph.exclusionGroupAssignmentTarget"
ESP_TYPE = "#microsoft.graph.windows10EnrollmentCompletionPageConfiguration"


def _targets(assignments: list[dict]) -> tuple[bool, set[str], set[str]]:
    all_devices, include, exclude = False, set(), set()
    for a in assignments or []:
        t = a.get("target") or {}
        kind = t.get("@odata.type")
        if kind == ALL_DEVICES:
            all_devices = True
        elif kind == GROUP:
            include.add(t.get("groupId"))
        elif kind == EXCLUDE:
            exclude.add(t.get("groupId"))
    return all_devices, include, exclude


def _applies(assignments: list[dict], groups: set[str]) -> bool:
    all_devices, include, exclude = _targets(assignments)
    if exclude & groups:
        return False
    return all_devices or bool(include & groups)


def _intent(assignments: list[dict], groups: set[str]) -> str | None:
    for a in assignments or []:
        t = a.get("target") or {}
        if t.get("@odata.type") == ALL_DEVICES or t.get("groupId") in groups:
            return a.get("intent")
    return None


async def list_profiles(g: GraphClient) -> dict:
    profiles, enrollment = await asyncio.gather(
        g.get_all("deviceManagement/windowsAutopilotDeploymentProfiles", {"$expand": "assignments"}),
        g.get_all("deviceManagement/deviceEnrollmentConfigurations", {"$expand": "assignments"}),
    )
    esp = [c for c in enrollment if c.get("@odata.type") == ESP_TYPE]
    return {
        "autopilot_profiles": [
            {
                "id": p["id"],
                "displayName": p.get("displayName"),
                "type": p.get("@odata.type", "").rsplit(".", 1)[-1],
                "deviceType": p.get("deviceType"),
                "deviceNameTemplate": p.get("deviceNameTemplate"),
                "assigned_group_ids": sorted(_targets(p.get("assignments", []))[1]),
            }
            for p in profiles
        ],
        "esp_configs": [
            {
                "id": c["id"],
                "displayName": c.get("displayName"),
                "priority": c.get("priority"),
                "blocking_app_ids": c.get("selectedMobileAppIds", []),
                "timeout_min": c.get("installProgressTimeoutInMinutes"),
                "assigned_group_ids": sorted(_targets(c.get("assignments", []))[1]),
            }
            for c in esp
        ],
    }


async def _win32_apps(g: GraphClient, groups: set[str]) -> list[dict]:
    # ASSUMPTION: $expand=assignments works on the mobileApps list in beta; if Graph
    # rejects it, fall back to GET mobileApps/{id}/assignments per app.
    apps = await g.get_all(
        "deviceAppManagement/mobileApps",
        {"$filter": "isof('microsoft.graph.win32LobApp')", "$expand": "assignments"},
    )
    out = []
    for app in apps:
        if not _applies(app.get("assignments", []), groups):
            continue
        intent = _intent(app.get("assignments", []), groups)
        if intent not in ("required", None):
            continue  # available/uninstall do not install during Autopilot
        detail = await g.get(f"deviceAppManagement/mobileApps/{app['id']}")
        files = []
        ver = detail.get("committedContentVersion")
        if ver:
            # Metadata only. Graph does not return fileEncryptionInfo and normally gives a null
            # azureStorageUri for committed content; intunewin/downloader.py resolves real bytes
            # and keys from data/cdn_cache.json or [intunewin_sources] instead.
            files = await g.get_all(
                f"deviceAppManagement/mobileApps/{app['id']}/microsoft.graph.win32LobApp/contentVersions/{ver}/files"
            )
        out.append(
            {
                "id": app["id"],
                "displayName": detail.get("displayName"),
                "displayVersion": detail.get("displayVersion"),
                "fileName": detail.get("fileName"),
                "size": detail.get("size"),
                "installCommandLine": detail.get("installCommandLine"),
                "installExperience": detail.get("installExperience"),  # runAsAccount, deviceRestartBehavior, maxRunTime
                "returnCodes": detail.get("returnCodes", []),
                "rules": detail.get("rules") or detail.get("detectionRules") or [],
                "committedContentVersion": ver,
                "content_files": [
                    {"name": f.get("name"), "size": f.get("size"), "sizeEncrypted": f.get("sizeEncrypted"),
                     "azureStorageUri": f.get("azureStorageUri")}  # usually null; tolerated
                    for f in files
                ],
            }
        )
    return out


async def _settings_catalog(g: GraphClient, groups: set[str]) -> list[dict]:
    policies = await g.get_all(
        "deviceManagement/configurationPolicies",
        {"$expand": "assignments", "$filter": "platforms has 'windows10'"},
    )
    out = []
    for p in policies:
        if not _applies(p.get("assignments", []), groups):
            continue
        settings = await g.get_all(f"deviceManagement/configurationPolicies/{p['id']}/settings")
        out.append(
            {
                "id": p["id"],
                "name": p.get("name"),
                "technologies": p.get("technologies"),
                "settingCount": p.get("settingCount", len(settings)),
                "settings": settings,
            }
        )
    return out


async def _scripts(g: GraphClient, groups: set[str]) -> list[dict]:
    scripts = await g.get_all("deviceManagement/deviceManagementScripts", {"$expand": "assignments"})
    out = []
    for s in scripts:
        if not _applies(s.get("assignments", []), groups):
            continue
        detail = await g.get(f"deviceManagement/deviceManagementScripts/{s['id']}")  # includes scriptContent (base64)
        out.append(
            {
                "id": s["id"],
                "displayName": detail.get("displayName"),
                "fileName": detail.get("fileName"),
                "runAsAccount": detail.get("runAsAccount"),
                "enforceSignatureCheck": detail.get("enforceSignatureCheck"),
                "runAs32Bit": detail.get("runAs32Bit"),
                "scriptContent": detail.get("scriptContent"),
            }
        )
    return out


async def resolve_payload(g: GraphClient, profile_id: str, extra_group_ids: list[str] | None = None) -> tuple[dict, float]:
    payload_id = f"pl-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    g.context["payload_id"] = payload_id
    t0 = time.perf_counter()
    try:
        profile = await g.get(
            f"deviceManagement/windowsAutopilotDeploymentProfiles/{profile_id}", {"$expand": "assignments"}
        )
        groups = _targets(profile.get("assignments", []))[1] | set(extra_group_ids or [])
        group_info = await asyncio.gather(
            *(g.get(f"groups/{gid}", {"$select": "id,displayName,groupTypes,membershipRule"}) for gid in sorted(groups))
        )
        enrollment = await g.get_all("deviceManagement/deviceEnrollmentConfigurations", {"$expand": "assignments"})
        esp = sorted(
            (c for c in enrollment if c.get("@odata.type") == ESP_TYPE and _applies(c.get("assignments", []), groups)),
            key=lambda c: c.get("priority", 0),
        )
        apps, policies, scripts = await asyncio.gather(
            _win32_apps(g, groups), _settings_catalog(g, groups), _scripts(g, groups)
        )
    finally:
        g.context["payload_id"] = None
    graph_ms = (time.perf_counter() - t0) * 1000

    esp_blocking = set(esp[0].get("selectedMobileAppIds", [])) if esp else set()
    for a in apps:
        a["esp_blocking"] = a["id"] in esp_blocking
    payload = {
        "payload_id": payload_id,
        "profile": {k: profile.get(k) for k in ("id", "displayName", "deviceType", "deviceNameTemplate",
                                                 "outOfBoxExperienceSetting", "outOfBoxExperienceSettings")},
        "target_group_ids": sorted(groups),
        "groups": group_info,
        "esp": esp[0] if esp else None,
        "apps": apps,
        "settings_catalog": policies,
        "scripts": scripts,
        "not_modelled": [
            "assignment filters",
            "dynamic group evaluation",
            "user-targeted content",
            "Win32 app dependencies/supersedence",
            "LOB/MSI/Store apps",
            "legacy device configuration profiles",
        ],
    }
    return payload, graph_ms
