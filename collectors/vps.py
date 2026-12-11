"""Generic VPS collector — inventory JSON and/or structured CIS-oriented gaps."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import CheckResult, evaluate_flags, gap, load_inventory_file, passed


def _inv() -> dict[str, Any]:
    data = load_inventory_file()
    return data or {}


def _has(inv: dict[str, Any], *keys: str) -> bool:
    for key in keys:
        if key in inv and inv[key] not in (None, "", [], {}):
            return True
    return False


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-access-review"
    inv = _inv()
    if inv.get("_error"):
        return gap(cid, "VPS inventory file unreadable.", inventory_error=inv.get("_error"))
    if not inv:
        return gap(
            cid,
            "SSH skipped by default. Pass `--inventory path.json` to the runner or renew SSH access.",
            required_evidence=["ssh_keys_only", "sudoers_policy", "shared_root_usage", "mfa_bastion"],
        )
    return evaluate_flags(
        cid,
        ok_signals={
            "ssh_keys_only": bool(inv.get("ssh_keys_only")),
            "inventory_present": True,
        },
        warn_signals={
            "sudo": inv.get("sudo"),
            "shared_root": inv.get("shared_root"),
        },
        fail_signals={"password_ssh_enabled": inv.get("ssh_keys_only") is False},
        summary_pass="Inventory indicates hardened SSH access posture.",
        summary_gap="Inventory present but SSH/sudo posture incomplete.",
        summary_fail="Inventory reports password-based SSH enabled.",
    )


def _encryption(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-encryption"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need inventory for disk/TLS encryption evidence.",
            required_evidence=["disk_encryption_luks", "tls_certs", "cert_expiry"],
        )
    return evaluate_flags(
        cid,
        ok_signals={"disk_encryption": bool(inv.get("disk_encryption")), "tls_certs": _has(inv, "tls_certs", "certificates")},
        warn_signals={"tls_certs_detail": inv.get("tls_certs")},
        fail_signals={"unencrypted_disk": inv.get("disk_encryption") is False},
        summary_pass="Disk/TLS encryption signals present in inventory.",
        summary_gap="Encryption fields incomplete in inventory.",
        summary_fail="Inventory reports unencrypted disk.",
    )


def _logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-logging-audit"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need inventory for logging/auditd evidence.",
            required_evidence=["syslog_or_journald", "auditd", "remote_log_shipping"],
        )
    return evaluate_flags(
        cid,
        ok_signals={"syslog": bool(inv.get("syslog") or inv.get("journald")), "auditd": bool(inv.get("auditd"))},
        warn_signals={"log_shipping": inv.get("log_shipping")},
        fail_signals={},
        summary_pass="Logging/audit signals present in inventory.",
        summary_gap="Logging/audit coverage incomplete — add remote shipping.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-network-exposure"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need inventory for firewall/listening ports.",
            required_evidence=["firewall", "listening_ports", "fail2ban"],
        )
    open_ports = inv.get("listening_ports") or []
    risky = []
    if isinstance(open_ports, list):
        for p in open_ports:
            try:
                port = int(p if not isinstance(p, dict) else p.get("port"))
            except (TypeError, ValueError):
                continue
            if port in {22, 3306, 5432, 6379, 27017, 3389} and (
                not isinstance(p, dict) or p.get("public") is True or p.get("bind") in {"0.0.0.0", "::"}
            ):
                risky.append(port)
    return evaluate_flags(
        cid,
        ok_signals={"firewall": bool(inv.get("firewall")), "fail2ban": bool(inv.get("fail2ban"))},
        warn_signals={"listening_ports": open_ports, "risky_public_ports": risky},
        fail_signals={"db_ports_public": bool(risky)},
        summary_pass="Firewall/port inventory looks controlled.",
        summary_gap="Firewall/port posture incomplete.",
        summary_fail="Inventory reports sensitive ports publicly reachable.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-data-surfaces"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need inventory for local data stores.",
            required_evidence=["databases", "data_dirs", "mounts"],
        )
    return passed(
        cid,
        "Local data-store leads from inventory.",
        databases=inv.get("databases"),
        data_dirs=inv.get("data_dirs"),
        mounts=inv.get("mounts"),
        note="Presence is an investigation lead, not proof of personal data.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-residency-regions"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need provider/region/country in inventory for transfer assessments.",
            required_evidence=["provider", "region", "country"],
        )
    if not _has(inv, "provider", "region", "country"):
        return gap(cid, "Inventory missing provider/region/country.", inventory_keys=sorted(inv.keys())[:30])
    return passed(
        cid,
        "Hosting residency signals from inventory.",
        provider=inv.get("provider"),
        region=inv.get("region"),
        country=inv.get("country"),
    )


def _backup(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-backup-retention"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need backup inventory (jobs, offsite, retention_days).",
            required_evidence=["backups", "offsite", "retention_days"],
        )
    retention = inv.get("retention_days")
    return evaluate_flags(
        cid,
        ok_signals={"backups": bool(inv.get("backups")), "offsite": bool(inv.get("offsite"))},
        warn_signals={"retention_days": retention},
        fail_signals={"no_backups": inv.get("backups") is False},
        summary_pass="Backup/offsite signals present.",
        summary_gap="Backup posture incomplete in inventory.",
        summary_fail="Inventory reports no backups.",
    )


def _patch(profile: dict, access_ok: bool) -> CheckResult:
    cid = "vps-patch-hardening"
    inv = _inv()
    if not inv or inv.get("_error"):
        return gap(
            cid,
            "Need OS/patch/hardening inventory.",
            required_evidence=["unattended_upgrades", "os_version", "hardening_baseline"],
        )
    return evaluate_flags(
        cid,
        ok_signals={
            "unattended_upgrades": bool(inv.get("unattended_upgrades")),
            "os_version": bool(inv.get("os_version")),
        },
        warn_signals={"hardening": inv.get("hardening") or inv.get("hardening_baseline")},
        fail_signals={},
        summary_pass="Patch/hardening signals present.",
        summary_gap="Patch/hardening fields incomplete — map to CIS baseline.",
    )


HANDLERS = {
    "vps-access-review": _access_review,
    "vps-encryption": _encryption,
    "vps-logging-audit": _logging,
    "vps-network-exposure": _network,
    "vps-data-surfaces": _data_surfaces,
    "vps-residency-regions": _residency,
    "vps-backup-retention": _backup,
    "vps-patch-hardening": _patch,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("vps", out_dir)
