"""Normalize Graph Win32 app rules into the spec the guest evaluates.

Graph (beta) exposes win32LobApp.rules with ruleType 'detection' or 'requirement'.
Evaluation itself happens inside the VM (scripts/modules/AutopilotSim/guest/
Invoke-SimGuestBuild.ps1, function Test-SimRule), because only the guest has the
real file system and registry after install. Python only shapes the data.

Normalized rule:
  {"kind": "file|registry|msi|script", "rule_type": "detection|requirement", ...fields}
"""

from __future__ import annotations

import base64

_KIND = {
    "#microsoft.graph.win32LobAppFileSystemRule": "file",
    "#microsoft.graph.win32LobAppRegistryRule": "registry",
    "#microsoft.graph.win32LobAppProductCodeRule": "msi",
    "#microsoft.graph.win32LobAppPowerShellScriptRule": "script",
    # v1.0 detectionRules names
    "#microsoft.graph.win32LobAppFileSystemDetection": "file",
    "#microsoft.graph.win32LobAppRegistryDetection": "registry",
    "#microsoft.graph.win32LobAppProductCodeDetection": "msi",
    "#microsoft.graph.win32LobAppPowerShellScriptDetection": "script",
}


def normalize_rule(rule: dict) -> dict:
    kind = _KIND.get(rule.get("@odata.type", ""))
    if not kind:
        return {"kind": "unsupported", "odata_type": rule.get("@odata.type")}
    base = {"kind": kind, "rule_type": rule.get("ruleType", "detection")}
    if kind == "file":
        base.update(
            path=rule.get("path"),
            file_or_folder=rule.get("fileOrFolderName"),
            check_32bit_on_64=rule.get("check32BitOn64System", False),
            operation=rule.get("operationType") or rule.get("detectionType"),
            operator=rule.get("operator", "notConfigured"),
            value=rule.get("comparisonValue") or rule.get("detectionValue"),
        )
    elif kind == "registry":
        base.update(
            key_path=rule.get("keyPath"),
            value_name=rule.get("valueName"),
            check_32bit_on_64=rule.get("check32BitOn64System", False),
            operation=rule.get("operationType") or rule.get("detectionType"),
            operator=rule.get("operator", "notConfigured"),
            value=rule.get("comparisonValue") or rule.get("detectionValue"),
        )
    elif kind == "msi":
        base.update(
            product_code=rule.get("productCode"),
            version_operator=rule.get("productVersionOperator", "notConfigured"),
            version=rule.get("productVersion"),
        )
    elif kind == "script":
        content = rule.get("scriptContent") or ""
        base.update(
            script_b64=content,
            script_bytes=len(base64.b64decode(content)) if content else 0,
            enforce_signature_check=rule.get("enforceSignatureCheck", False),
            run_as_32bit=rule.get("runAs32Bit", False),
            run_as_account=rule.get("runAsAccount", "system"),
            # requirement scripts also carry operationType/operator/comparisonValue
            operation=rule.get("operationType"),
            operator=rule.get("operator"),
            value=rule.get("comparisonValue"),
        )
    return base


def build_rule_spec(app: dict) -> dict:
    rules = [normalize_rule(r) for r in app.get("rules", [])]
    return {
        "detection": [r for r in rules if r.get("rule_type") == "detection"],
        "requirement": [r for r in rules if r.get("rule_type") == "requirement"],
        "unsupported": [r for r in rules if r["kind"] == "unsupported"],
    }
