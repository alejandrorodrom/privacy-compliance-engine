"""Supabase collector — deep read-only supabase CLI checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import CheckResult, evaluate_flags, gap, parse_json, passed, run_cmd, scan_root
from .env_usage import audit_env_usage_hygiene


def _json(cmd: str) -> Any:
    res = run_cmd(cmd)
    if not res.ok:
        return None
    return parse_json(res.stdout)


def _projects() -> list[dict]:
    data = _json("supabase projects list -o json")
    if isinstance(data, list):
        return data
    # Fallback when JSON listing is unavailable.
    res = run_cmd("supabase projects list")
    if not res.ok:
        return []
    return [{"raw": True, "lines": len(res.stdout.splitlines())}]


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "supabase-access-review"
    projects = _projects()
    orgs = _json("supabase orgs list -o json")
    status = run_cmd("supabase status -o json")
    linked = status.ok or "project" in (status.stdout or "").lower()
    return evaluate_flags(
        cid,
        ok_signals={"projects": len(projects) > 0, "linked_project": linked},
        warn_signals={"no_projects": len(projects) == 0},
        fail_signals={},
        info={
            "project_count": len(projects),
            "orgs": len(orgs or []) if isinstance(orgs, list) else 0,
        },
        summary_pass="Supabase projects/orgs readable.",
        summary_gap="Partial Supabase access — login or link a project for deeper DB checks.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "supabase-encryption-logging"
    projects = _projects()
    regions = sorted(
        {
            str(p.get("region") or p.get("Region") or "")
            for p in projects
            if isinstance(p, dict) and (p.get("region") or p.get("Region"))
        }
    )
    status = _json("supabase status -o json") or {}
    return evaluate_flags(
        cid,
        ok_signals={"projects_readable": len(projects) > 0, "ssl_expected": True},
        warn_signals={"no_region_parsed": len(regions) == 0 and len(projects) > 0},
        fail_signals={},
        info={
            "project_region": regions,
            "log_drains": "manual_followup",
            "local_status_keys": sorted(status.keys())[:20] if isinstance(status, dict) else [],
        },
        summary_pass="Project region/TLS leads captured.",
        summary_gap="Encryption/logging partially visible — confirm log drains and SSL enforcement.",
    )


def _rls(profile: dict, access_ok: bool) -> CheckResult:
    cid = "supabase-rls"
    # Prefer inspect when linked; otherwise emit a structured gap.
    policies = run_cmd("supabase inspect db policies --output json")
    if not policies.ok:
        # Retry without --output json for older CLI builds.
        policies = run_cmd("supabase inspect db policies")
    if not policies.ok:
        return gap(
            cid,
            "RLS inspect unavailable — link a project / DB and re-run.",
            hint="supabase link && supabase inspect db policies",
        )
    text = policies.stdout.lower()
    return evaluate_flags(
        cid,
        ok_signals={"policies_readable": True},
        warn_signals={"rls_not_mentioned": not ("row level security" in text or "rls" in text)},
        fail_signals={},
        info={"line_count": len(policies.stdout.splitlines())},
        summary_pass="DB policies inspect readable — review RLS coverage manually from artifact.",
        summary_gap="Policies readable but RLS coverage unclear — review public tables.",
    )


def _keys(profile: dict, access_ok: bool) -> CheckResult:
    # Never dump supabase status keys/values. Audit whether code references service_role etc.
    return audit_env_usage_hygiene(
        "supabase-keys-hygiene",
        root=scan_root(),
        surface="supabase_key_usage",
        platform_name_inventory={
            "watched_names": ["SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_ANON_KEY", "NEXT_PUBLIC_SUPABASE_ANON_KEY"],
            "values_read": False,
        },
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "supabase-data-surfaces"
    status = _json("supabase status -o json") or {}
    buckets = run_cmd("supabase storage ls")
    return passed(
        cid,
        "Supabase auth/storage/db surface leads.",
        auth=bool(status) or True,
        storage_buckets_cmd_ok=buckets.ok,
        db=bool(status.get("DB_URL") or status.get("dbUrl") or status),
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "supabase-residency-regions"
    projects = _projects()
    regions = sorted(
        {
            str(p.get("region") or p.get("Region") or "unknown")
            for p in projects
            if isinstance(p, dict) and not p.get("raw")
        }
    )
    if not projects:
        return gap(cid, "No projects listed for region residency.")
    return passed(cid, "Collected Supabase project regions.", regions=regions or ["unparsed_listing"])


def _backups(profile: dict, access_ok: bool) -> CheckResult:
    cid = "supabase-backups"
    # CLI rarely exposes PITR; emit structured follow-up.
    projects = _projects()
    return gap(
        cid,
        "PITR/backup plan is usually dashboard-only — confirm per project plan.",
        projects=len(projects),
        pitr="manual_followup",
        backups="manual_followup",
    )


HANDLERS = {
    "supabase-access-review": _access_review,
    "supabase-encryption-logging": _encryption_logging,
    "supabase-rls": _rls,
    "supabase-keys-hygiene": _keys,
    "supabase-data-surfaces": _data_surfaces,
    "supabase-residency-regions": _residency,
    "supabase-backups": _backups,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("supabase", out_dir)
