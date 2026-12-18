"""GCP collector — deep read-only gcloud checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import CheckResult, evaluate_flags, gap, parse_json, passed, run_cmd, scan_root
from .env_usage import audit_env_usage_hygiene


def _json(args: list[str] | str) -> Any:
    res = run_cmd(args)
    if not res.ok:
        return None
    return parse_json(res.stdout)


def _project() -> str:
    return (run_cmd(["gcloud", "config", "get-value", "project"]).stdout or "").strip()


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-access-review"
    accounts = parse_json(
        run_cmd(["gcloud", "auth", "list", "--filter=status:ACTIVE", "--format=json"]).stdout
    ) or []
    sas = _json(["gcloud", "iam", "service-accounts", "list", "--format=json"])
    project = _project()
    policy = (
        _json(["gcloud", "projects", "get-iam-policy", project, "--format=json"]) if project else None
    )
    bindings = (policy or {}).get("bindings") or []
    return evaluate_flags(
        cid,
        ok_signals={
            "active_account": isinstance(accounts, list) and len(accounts) > 0,
            "service_accounts_readable": sas is not None,
        },
        warn_signals={"no_project": not bool(project)},
        fail_signals={},
        info={
            "service_accounts": len(sas or []) if isinstance(sas, list) else 0,
            "iam_bindings": len(bindings),
            "project": project or None,
        },
        summary_pass="GCP IAM/service-account posture readable.",
        summary_gap="Partial GCP IAM signals — confirm project and IAM policy access.",
    )


def _encryption(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-encryption"
    disks = _json(["gcloud", "compute", "disks", "list", "--format=json"])
    keyrings = _json(["gcloud", "kms", "keyrings", "list", "--location=global", "--format=json"])
    buckets = _json(["gcloud", "storage", "buckets", "list", "--format=json"])
    cmek_disks = 0
    google_managed = 0
    for d in disks or []:
        enc = (d or {}).get("diskEncryptionKey") or {}
        if enc.get("kmsKeyName"):
            cmek_disks += 1
        else:
            google_managed += 1
    return evaluate_flags(
        cid,
        ok_signals={"disks_readable": disks is not None, "buckets_readable": buckets is not None},
        warn_signals={},
        fail_signals={},
        info={
            "cmek_disks": cmek_disks,
            "google_managed_disks": google_managed,
            "kms_keyrings_global": len(keyrings or []) if isinstance(keyrings, list) else 0,
            "buckets": len(buckets or []) if isinstance(buckets, list) else 0,
        },
        summary_pass="Disk/bucket encryption signals readable.",
        summary_gap="Could not fully assess CMEK/default encryption — review KMS and disk settings.",
    )


def _logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-logging-audit"
    sinks = _json(["gcloud", "logging", "sinks", "list", "--format=json"])
    project = _project()
    policy = (
        _json(["gcloud", "projects", "get-iam-policy", project, "--format=json"]) if project else None
    )
    audit = (policy or {}).get("auditConfigs") or []
    sinks_list = sinks if isinstance(sinks, list) else None
    return evaluate_flags(
        cid,
        ok_signals={"logging_sinks": bool(sinks_list)},
        warn_signals={"no_audit_configs": len(audit) == 0},
        fail_signals={"no_sinks": sinks_list is not None and len(sinks_list) == 0},
        info={
            "logging_sinks": len(sinks_list or []),
            "audit_configs": len(audit),
            "sinks_readable": sinks is not None,
        },
        summary_pass="Logging sinks / audit config signals present.",
        summary_gap="Logging sinks or Data Access audit configs may be missing.",
        summary_fail="No logging sinks visible.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-network-exposure"
    rules = _json(["gcloud", "compute", "firewall-rules", "list", "--format=json"])
    instances = _json(["gcloud", "compute", "instances", "list", "--format=json"])
    open_rules = 0
    for r in rules or []:
        if r.get("disabled") is True:
            continue
        # Deny rules are protective; only count ALLOW ingress.
        if r.get("denied") and not r.get("allowed"):
            continue
        if not r.get("allowed"):
            continue
        source = r.get("sourceRanges") or []
        if "0.0.0.0/0" in source and (r.get("direction") or "INGRESS") == "INGRESS":
            open_rules += 1
    external = 0
    for inst in instances or []:
        for ni in inst.get("networkInterfaces") or []:
            if ni.get("accessConfigs"):
                external += 1
    return evaluate_flags(
        cid,
        ok_signals={"firewall_readable": rules is not None},
        warn_signals={"external_ips_present": external > 0},
        fail_signals={"world_open_ingress": open_rules > 0},
        info={"open_firewall": open_rules, "external_ips": external},
        summary_pass="No world-open ALLOW ingress firewall rules detected.",
        summary_gap="Network signals partial — review firewall and external IPs.",
        summary_fail="ALLOW ingress firewall rules allow 0.0.0.0/0.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-data-surfaces"
    buckets = _json(["gcloud", "storage", "buckets", "list", "--format=json"])
    sql = _json(["gcloud", "sql", "instances", "list", "--format=json"])
    firestore = _json(["gcloud", "firestore", "databases", "list", "--format=json"])
    bq = _json(["gcloud", "alpha", "bq", "datasets", "list", "--format=json"])
    if bq is None:
        bq = _json(["bq", "ls", "--format=json"])
    counts = {
        "gcs_buckets": len(buckets or []) if isinstance(buckets, list) else 0,
        "cloud_sql": len(sql or []) if isinstance(sql, list) else 0,
        "bigquery_datasets": len(bq or []) if isinstance(bq, list) else 0,
        "firestore": len(firestore or []) if isinstance(firestore, list) else 0,
    }
    return passed(
        cid,
        "Inventoried GCP storage surfaces (counts only).",
        counts=counts,
        note="Counts are investigation leads, not proof of personal data processing.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-residency-regions"
    project = _project()
    region = (run_cmd(["gcloud", "config", "get-value", "compute/region"]).stdout or "").strip()
    zone = (run_cmd(["gcloud", "config", "get-value", "compute/zone"]).stdout or "").strip()
    if not project:
        return gap(cid, "No active gcloud project configured.")
    return passed(
        cid,
        "Captured GCP project/region signals.",
        project_id=project,
        compute_region=region or None,
        compute_zone=zone or None,
    )


def _backup(profile: dict, access_ok: bool) -> CheckResult:
    cid = "gcp-backup-retention"
    sql = _json(["gcloud", "sql", "instances", "list", "--format=json"]) or []
    snaps = _json(["gcloud", "compute", "snapshots", "list", "--format=json"]) or []
    backups_enabled = sum(
        1
        for i in sql
        if ((i.get("settings") or {}).get("backupConfiguration") or {}).get("enabled")
    )
    return evaluate_flags(
        cid,
        ok_signals={
            "sql_backups_enabled": backups_enabled > 0,
            "disk_snapshots": isinstance(snaps, list) and len(snaps) > 0,
        },
        warn_signals={"sql_without_backups": isinstance(sql, list) and len(sql) > backups_enabled},
        fail_signals={},
        info={"sql_instances": len(sql) if isinstance(sql, list) else 0, "sql_backups_enabled": backups_enabled, "disk_snapshots": len(snaps) if isinstance(snaps, list) else 0},
        summary_pass="SQL backup / snapshot signals present.",
        summary_gap="Backup/snapshot posture incomplete — verify PITR and snapshot policy.",
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    secrets = _json(["gcloud", "secrets", "list", "--format=json"]) or []
    names = []
    if isinstance(secrets, list):
        for item in secrets:
            n = item.get("name") or item.get("Name")
            if isinstance(n, str):
                # Normalize ``projects/.../secrets/NAME`` down to ``NAME``.
                names.append(n.rsplit("/", 1)[-1])
    return audit_env_usage_hygiene(
        "gcp-secrets-hygiene",
        root=scan_root(),
        surface="gcp_secret_manager",
        platform_name_inventory={"names": names[:200], "count": len(names), "values_read": False},
    )


HANDLERS = {
    "gcp-access-review": _access_review,
    "gcp-encryption": _encryption,
    "gcp-logging-audit": _logging,
    "gcp-network-exposure": _network,
    "gcp-data-surfaces": _data_surfaces,
    "gcp-residency-regions": _residency,
    "gcp-backup-retention": _backup,
    "gcp-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("gcp", out_dir)
