"""Azure collector — deep read-only az CLI checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import CheckResult, evaluate_flags, gap, parse_json, passed, run_cmd, scan_root
from .env_usage import audit_env_usage_hygiene

# Align with AWS: public HTTP(S) alone is not an automatic fail.
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 6379, 27017, 9200, 1433}


def _json(args: list[str] | str) -> Any:
    res = run_cmd(args)
    if not res.ok:
        return None
    return parse_json(res.stdout)


def _ports_from_nsg_rule(rule: dict[str, Any]) -> set[int]:
    raw = rule.get("destinationPortRange") or rule.get("destinationPortRanges") or "*"
    ports: set[int] = set()
    values = raw if isinstance(raw, list) else [raw]
    for item in values:
        text = str(item or "").strip()
        if not text or text == "*":
            return set(SENSITIVE_PORTS)  # treat * as potentially sensitive
        if "-" in text:
            try:
                a, b = text.split("-", 1)
                ports.update(range(int(a), int(b) + 1))
            except ValueError:
                continue
        else:
            try:
                ports.add(int(text))
            except ValueError:
                continue
    return ports


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-access-review"
    acct = _json(["az", "account", "show", "-o", "json"])
    roles = _json(["az", "role", "assignment", "list", "--all", "-o", "json"]) or []
    privileged = [
        r
        for r in roles
        if str((r.get("roleDefinitionName") or "")).lower()
        in {"owner", "contributor", "user access administrator"}
    ]
    return evaluate_flags(
        cid,
        ok_signals={"subscription": bool(acct), "role_assignments_readable": isinstance(roles, list)},
        warn_signals={"many_privileged_roles": len(privileged) > 10},
        fail_signals={},
        info={"role_assignments": len(roles), "owner_contributor": len(privileged)},
        summary_pass="Azure subscription/RBAC signals readable.",
        summary_gap="Partial RBAC visibility — confirm reader rights on the subscription.",
    )


def _encryption(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-encryption"
    storage = _json(["az", "storage", "account", "list", "-o", "json"]) or []
    vaults = _json(["az", "keyvault", "list", "-o", "json"]) or []
    disks = _json(["az", "disk", "list", "-o", "json"]) or []
    enc_storage = sum(1 for s in storage if (s.get("encryption") or {}).get("services"))
    enc_disks = sum(1 for d in disks if d.get("encryption") or d.get("encryptionSettingsCollection"))
    return evaluate_flags(
        cid,
        ok_signals={"storage_encryption": enc_storage > 0, "key_vaults": len(vaults) > 0},
        warn_signals={"disks_without_encryption_metadata": len(disks) > enc_disks},
        fail_signals={},
        info={
            "storage_accounts": len(storage),
            "storage_encryption": enc_storage,
            "key_vaults": len(vaults),
            "disk_encryption": enc_disks,
            "disks": len(disks),
        },
        summary_pass="Storage/Key Vault encryption signals present.",
        summary_gap="Encryption signals incomplete — review storage, disks, and Key Vault.",
    )


def _logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-logging-audit"
    activity = run_cmd(
        ["az", "monitor", "activity-log", "list", "--offset", "1d", "--max-events", "5", "-o", "json"]
    )
    diag = _json(["az", "monitor", "diagnostic-settings", "subscription", "list", "-o", "json"])
    diag_count = len((diag or {}).get("value") or diag or []) if diag else 0
    return evaluate_flags(
        cid,
        ok_signals={"activity_log": activity.ok},
        warn_signals={"no_diagnostic_settings": diag_count == 0},
        fail_signals={},
        info={"diagnostic_settings": diag_count},
        summary_pass="Activity log readable.",
        summary_gap="Logging/diagnostic settings partially visible.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-network-exposure"
    nsgs_raw = _json(["az", "network", "nsg", "list", "-o", "json"])
    nsgs = nsgs_raw or []
    public_ips = _json(["az", "network", "public-ip", "list", "-o", "json"]) or []
    open_nsg = 0
    for nsg in nsgs:
        for rule in nsg.get("securityRules") or []:
            if str(rule.get("provisioningState", "Succeeded")).lower() not in {
                "succeeded",
                "",
            }:
                continue
            if str(rule.get("direction", "")).lower() != "inbound":
                continue
            if str(rule.get("access", "")).lower() != "allow":
                continue
            src = str(rule.get("sourceAddressPrefix") or "")
            prefixes = rule.get("sourceAddressPrefixes") or []
            world = src in {"*", "Internet", "0.0.0.0/0"} or any(
                p in {"*", "Internet", "0.0.0.0/0"} for p in prefixes
            )
            if not world:
                continue
            ports = _ports_from_nsg_rule(rule)
            # Public 80/443 alone is not a fail; sensitive admin/DB ports are.
            if ports & SENSITIVE_PORTS or ports == set(SENSITIVE_PORTS):
                open_nsg += 1
    return evaluate_flags(
        cid,
        ok_signals={"nsgs_readable": nsgs_raw is not None},
        warn_signals={"public_ips_present": len(public_ips) > 0},
        fail_signals={"internet_allow_sensitive_ports": open_nsg > 0},
        info={"open_nsg_sensitive": open_nsg, "public_ips": len(public_ips)},
        summary_pass="No Internet-allow NSG rules on sensitive ports detected.",
        summary_gap="NSG/public IP posture needs review.",
        summary_fail="NSG inbound allow from Internet/* on sensitive ports detected.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-data-surfaces"
    counts = {
        "storage_accounts": len(_json(["az", "storage", "account", "list", "-o", "json"]) or []),
        "sql_servers": len(_json(["az", "sql", "server", "list", "-o", "json"]) or []),
        "cosmos": len(_json(["az", "cosmosdb", "list", "-o", "json"]) or []),
        "webapps": len(_json(["az", "webapp", "list", "-o", "json"]) or []),
    }
    return passed(
        cid,
        "Inventoried Azure data surfaces (counts only).",
        counts=counts,
        note="Counts are investigation leads, not proof of personal data processing.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-residency-regions"
    acct = _json(["az", "account", "show", "-o", "json"]) or {}
    groups = _json(["az", "group", "list", "-o", "json"]) or []
    locations: dict[str, int] = {}
    for g in groups:
        loc = g.get("location") or "unknown"
        locations[loc] = locations.get(loc, 0) + 1
    if not acct:
        return gap(cid, "Could not read Azure account/location signals.")
    return passed(
        cid,
        "Captured Azure tenant/location signals.",
        tenant_id_present=bool(acct.get("tenantId")),
        cloud_name=acct.get("environmentName"),
        locations=locations,
    )


def _backup(profile: dict, access_ok: bool) -> CheckResult:
    cid = "azure-backup-retention"
    vaults = _json(["az", "backup", "vault", "list", "-o", "json"]) or []
    return evaluate_flags(
        cid,
        ok_signals={"recovery_vaults": len(vaults) > 0},
        warn_signals={"no_recovery_vaults": len(vaults) == 0},
        fail_signals={},
        info={"recovery_vaults": len(vaults)},
        summary_pass="Recovery Services vaults present.",
        summary_gap="No Recovery Services vaults visible — confirm backup coverage.",
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    # Vault inventory only — never `az keyvault secret show` / list secret values.
    vaults = _json(["az", "keyvault", "list", "-o", "json"]) or []
    names = [v.get("name") for v in vaults if isinstance(v, dict) and isinstance(v.get("name"), str)]
    return audit_env_usage_hygiene(
        "azure-secrets-hygiene",
        root=scan_root(),
        surface="azure_key_vault",
        platform_name_inventory={
            "key_vault_names": names[:100],
            "key_vault_count": len(names),
            "secret_values_read": False,
        },
    )


HANDLERS = {
    "azure-access-review": _access_review,
    "azure-encryption": _encryption,
    "azure-logging-audit": _logging,
    "azure-network-exposure": _network,
    "azure-data-surfaces": _data_surfaces,
    "azure-residency-regions": _residency,
    "azure-backup-retention": _backup,
    "azure-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("azure", out_dir)
