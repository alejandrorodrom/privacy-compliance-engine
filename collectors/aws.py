"""AWS collector — deep read-only CLI checks (never capture secrets)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import (
    CheckResult,
    CmdResult,
    count_items,
    evaluate_flags,
    gap,
    parse_json,
    passed,
    run_cmd,
    scan_root,
    tooling_incomplete,
)
from .env_usage import audit_env_usage_hygiene

SENSITIVE_PORTS = {22, 3389, 3306, 5432, 6379, 27017, 9200, 1433}
_IAM_DENIED_MARKERS = (
    "accessdenied",
    "unauthorizedoperation",
    "access denied",
    "not authorized to perform",
    "explicit deny",
)


def _is_iam_denied(res: CmdResult) -> bool:
    blob = f"{res.stderr or ''} {res.stdout or ''}".lower()
    return any(m in blob for m in _IAM_DENIED_MARKERS)


def _json(args: list[str] | str) -> Any:
    res = run_cmd(args)
    if not res.ok:
        if _is_iam_denied(res):
            return {"__access_denied__": True, "note": (res.stderr or "")[:200]}
        return None
    return parse_json(res.stdout)


def _denied(payload: Any) -> bool:
    return isinstance(payload, dict) and payload.get("__access_denied__") is True


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-access-review"
    summary_raw = _json(["aws", "iam", "get-account-summary", "--output", "json"])
    if _denied(summary_raw):
        return tooling_incomplete(
            cid,
            "IAM AccessDenied / insufficient permissions — tooling incomplete, not a product gap.",
            aws_error=summary_raw.get("note") if isinstance(summary_raw, dict) else None,
        )
    summary = (summary_raw or {}).get("SummaryMap") or {}
    pwd = _json(["aws", "iam", "get-account-password-policy", "--output", "json"])
    if _denied(pwd):
        pwd = None
    root_keys = int(summary.get("AccountAccessKeysPresent", 0) or 0) > 0
    no_account_mfa = int(summary.get("AccountMFAEnabled", 0) or 0) == 0
    users = int(summary.get("Users", 0) or 0)
    users_mfa = int(summary.get("UsersWithMFA", summary.get("MFADevicesInUse", 0)) or 0)
    if not summary and not pwd:
        return tooling_incomplete(
            cid,
            "IAM APIs returned no readable summary (permissions or offline) — not a product gap.",
        )
    return evaluate_flags(
        cid,
        ok_signals={
            "account_summary_readable": bool(summary),
            "password_policy_present": bool(pwd),
            "mfa_devices_ge_1": int(summary.get("MFADevices", 0) or 0) >= 1,
        },
        warn_signals={
            "root_account_access_keys": root_keys,
            "no_account_mfa": no_account_mfa,
            "users_without_mfa": users > users_mfa,
        },
        fail_signals={"root_access_keys_present": root_keys},
        info={"iam_users": users, "users_with_mfa": users_mfa},
        summary_pass="IAM account summary readable; MFA/password policy signals look healthy.",
        summary_gap="IAM readable with gaps (MFA/password policy/root keys) — investigate.",
        summary_fail="Root account access keys present — high-risk access posture.",
    )


def _encryption(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-encryption"
    ebs = _json(["aws", "ec2", "get-ebs-encryption-by-default", "--output", "json"])
    buckets_raw = _json(["aws", "s3api", "list-buckets", "--output", "json"])
    if _denied(ebs) and _denied(buckets_raw):
        return tooling_incomplete(
            cid,
            "Encryption APIs AccessDenied — tooling incomplete, not a product gap.",
        )
    if _denied(ebs):
        ebs = None
    buckets = ({} if _denied(buckets_raw) else (buckets_raw or {})).get("Buckets") or []
    enc_ok = 0
    enc_missing = 0
    for b in buckets[:8]:
        name = b.get("Name")
        if not isinstance(name, str) or not name:
            continue
        enc = _json(
            ["aws", "s3api", "get-bucket-encryption", "--bucket", name, "--output", "json"]
        )
        if enc and enc.get("ServerSideEncryptionConfiguration"):
            enc_ok += 1
        else:
            enc_missing += 1
    instances = (_json(["aws", "rds", "describe-db-instances", "--output", "json"]) or {}).get(
        "DBInstances"
    ) or []
    rds_unencrypted = sum(1 for i in instances if not i.get("StorageEncrypted"))
    return evaluate_flags(
        cid,
        ok_signals={
            "ebs_default_encryption": bool((ebs or {}).get("EbsEncryptionByDefault")),
            "s3_encryption_samples_ok": enc_ok > 0,
        },
        warn_signals={
            "s3_encryption_missing_samples": enc_missing > 0,
            "rds_unencrypted": rds_unencrypted > 0,
        },
        fail_signals={"rds_unencrypted_present": rds_unencrypted > 0},
        info={
            "s3_encryption_ok_samples": enc_ok,
            "s3_encryption_missing_samples": enc_missing,
            "s3_buckets_total": len(buckets),
            "rds_total": len(instances),
            "rds_unencrypted": rds_unencrypted,
        },
        summary_pass="Encryption defaults and sampled storage crypto signals look healthy.",
        summary_gap="Partial encryption signals — review S3 samples / EBS defaults.",
        summary_fail="Unencrypted RDS storage detected.",
    )


def _logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-logging-audit"
    trail_list = (_json(["aws", "cloudtrail", "describe-trails", "--output", "json"]) or {}).get(
        "trailList"
    ) or []
    detectors = (
        (_json(["aws", "guardduty", "list-detectors", "--output", "json"]) or {}).get("DetectorIds")
        or []
    )
    recorders = (
        (
            _json(["aws", "configservice", "describe-configuration-recorders", "--output", "json"])
            or {}
        ).get("ConfigurationRecorders")
        or []
    )
    return evaluate_flags(
        cid,
        ok_signals={
            "cloudtrail_present": len(trail_list) > 0,
            "multi_region_trail": any(t.get("IsMultiRegionTrail") for t in trail_list),
            "guardduty_detectors": len(detectors) > 0,
        },
        warn_signals={
            "no_config_recorders": len(recorders) == 0,
            "no_guardduty": len(detectors) == 0,
        },
        fail_signals={"no_cloudtrail": len(trail_list) == 0},
        info={
            "cloudtrail_trails": len(trail_list),
            "guardduty_detectors": len(detectors),
            "config_recorders": len(recorders),
        },
        summary_pass="CloudTrail/GuardDuty logging signals present.",
        summary_gap="Logging partially configured — strengthen CloudTrail/GuardDuty/Config.",
        summary_fail="No CloudTrail trails visible in this account/region context.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-network-exposure"
    sgs = _json(["aws", "ec2", "describe-security-groups", "--output", "json"])
    if _denied(sgs):
        return tooling_incomplete(
            cid,
            "EC2 security-groups AccessDenied — tooling incomplete, not a product gap.",
        )
    open_hits = []
    for sg in (sgs or {}).get("SecurityGroups") or []:
        for perm in sg.get("IpPermissions") or []:
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            ports: set[int] = set()
            if from_p is not None and to_p is not None:
                ports = set(range(int(from_p), int(to_p) + 1))
            for ipr in perm.get("IpRanges") or []:
                if ipr.get("CidrIp") == "0.0.0.0/0" and (
                    not ports or ports & SENSITIVE_PORTS or from_p in (None, -1)
                ):
                    open_hits.append(
                        {
                            "group": sg.get("GroupId"),
                            "from": from_p,
                            "to": to_p,
                            "proto": perm.get("IpProtocol"),
                        }
                    )
    public_rds = sum(
        1
        for i in (
            (_json(["aws", "rds", "describe-db-instances", "--output", "json"]) or {}).get(
                "DBInstances"
            )
            or []
        )
        if i.get("PubliclyAccessible")
    )
    return evaluate_flags(
        cid,
        ok_signals={"security_groups_readable": sgs is not None},
        warn_signals={"public_rds": public_rds > 0},
        fail_signals={"sensitive_ports_open_to_world": len(open_hits) > 0},
        info={"open_sg_rules": len(open_hits), "public_rds": public_rds, "open_hits_sample": open_hits[:10]},
        summary_pass="No world-open sensitive SG rules detected in this sample.",
        summary_gap="Network posture partially readable — review public exposure.",
        summary_fail="Security groups allow 0.0.0.0/0 on sensitive/open ports.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-data-surfaces"
    s3 = _json(["aws", "s3api", "list-buckets", "--output", "json"])
    counts = {
        "s3_buckets": len((s3 or {}).get("Buckets") or []),
        "rds_instances": len(
            (_json(["aws", "rds", "describe-db-instances", "--output", "json"]) or {}).get(
                "DBInstances"
            )
            or []
        ),
        "dynamodb_tables": len(
            (_json(["aws", "dynamodb", "list-tables", "--output", "json"]) or {}).get("TableNames")
            or []
        ),
        "elasticache_clusters": len(
            (_json(["aws", "elasticache", "describe-cache-clusters", "--output", "json"]) or {}).get(
                "CacheClusters"
            )
            or []
        ),
    }
    if sum(counts.values()) == 0 and s3 is None:
        return gap(cid, "Could not inventory AWS data surfaces (permissions/region).", counts=counts)
    return passed(
        cid,
        "Inventoried AWS storage surfaces (counts only).",
        counts=counts,
        note="Counts are investigation leads, not proof of personal data processing.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-residency-regions"
    ident = _json(["aws", "sts", "get-caller-identity", "--output", "json"])
    region = run_cmd(["aws", "configure", "get", "region"])
    regions = _json(["aws", "ec2", "describe-regions", "--all-regions", "--output", "json"])
    enabled = [
        r.get("RegionName")
        for r in ((regions or {}).get("Regions") or [])
        if r.get("OptInStatus") in (None, "opt-in-not-required", "opted-in")
    ]
    if not ident:
        return gap(cid, "Could not read caller identity/region signals.")
    return passed(
        cid,
        "Captured account/region residency signals (no secrets).",
        account_id_present=bool(ident.get("Account")),
        arn_present=bool(ident.get("Arn")),
        default_region=(region.stdout or "").strip() or None,
        regions_enabled_count=len(enabled),
    )


def _backup(profile: dict, access_ok: bool) -> CheckResult:
    cid = "aws-backup-retention"
    vaults = (_json(["aws", "backup", "list-backup-vaults", "--output", "json"]) or {}).get(
        "BackupVaultList"
    )
    retentions = [
        i.get("BackupRetentionPeriod")
        for i in (
            (_json(["aws", "rds", "describe-db-instances", "--output", "json"]) or {}).get(
                "DBInstances"
            )
            or []
        )
    ]
    low = [r for r in retentions if isinstance(r, int) and r < 7]
    vault_count = count_items(vaults)
    return evaluate_flags(
        cid,
        ok_signals={
            "backup_vaults": vault_count > 0,
            "rds_with_backup": any(bool(r) for r in retentions),
        },
        warn_signals={"rds_retention_under_7d": len(low) > 0},
        fail_signals={},
        info={
            "backup_vaults": vault_count,
            "rds_instances": len(retentions),
            "rds_retention_under_7d": len(low),
        },
        summary_pass="Backup vault / RDS retention signals present.",
        summary_gap="Backup/retention signals incomplete or short retention detected.",
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    # Names-only inventory (list-secrets / describe-parameters). Never GetSecretValue / get-parameter.
    sm = (_json(["aws", "secretsmanager", "list-secrets", "--output", "json"]) or {}).get("SecretList") or []
    params = (_json(["aws", "ssm", "describe-parameters", "--output", "json"]) or {}).get("Parameters") or []
    names = []
    for item in sm:
        n = item.get("Name")
        if isinstance(n, str):
            names.append(n)
    for item in params:
        n = item.get("Name")
        if isinstance(n, str):
            names.append(n)
    return audit_env_usage_hygiene(
        "aws-secrets-hygiene",
        root=scan_root(),
        surface="aws_secretsmanager_ssm",
        platform_name_inventory={
            "names": names[:200],
            "secretsmanager_name_count": len(sm),
            "ssm_param_name_count": len(params),
            "values_read": False,
        },
    )


HANDLERS = {
    "aws-access-review": _access_review,
    "aws-encryption": _encryption,
    "aws-logging-audit": _logging,
    "aws-network-exposure": _network,
    "aws-data-surfaces": _data_surfaces,
    "aws-residency-regions": _residency,
    "aws-backup-retention": _backup,
    "aws-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("aws", out_dir)
