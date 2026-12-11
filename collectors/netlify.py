"""Netlify collector — deep read-only netlify CLI checks."""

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


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "netlify-access-review"
    status = run_cmd(["netlify", "status"])
    sites = _json(["netlify", "sites:list", "--json"])
    return evaluate_flags(
        cid,
        ok_signals={
            "status": status.ok or "Logged in" in status.stdout,
            "site": "Site:" in status.stdout or bool(sites),
        },
        warn_signals={},
        fail_signals={},
        info={
            "team": "Team:" in status.stdout or "Account:" in status.stdout,
            "sites": len(sites or []) if isinstance(sites, list) else 0,
        },
        summary_pass="Netlify login/status readable.",
        summary_gap="Partial Netlify status — renew login or link a site.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "netlify-encryption-logging"
    sites = _json(["netlify", "sites:list", "--json"]) or []
    ssl = 0
    for s in sites if isinstance(sites, list) else []:
        if s.get("ssl_url") or s.get("ssl") or str(s.get("url") or "").startswith("https://"):
            ssl += 1
    return evaluate_flags(
        cid,
        ok_signals={"https": ssl > 0},
        warn_signals={"no_https_sites": ssl == 0 and isinstance(sites, list) and len(sites) > 0},
        fail_signals={},
        info={"https": ssl, "sites": len(sites) if isinstance(sites, list) else 0, "log_drains": "manual_followup"},
        summary_pass="HTTPS site signals present.",
        summary_gap="Confirm force-TLS and log drains.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "netlify-network-exposure"
    sites = _json(["netlify", "sites:list", "--json"]) or []
    functions = run_cmd(["netlify", "functions:list"])
    return evaluate_flags(
        cid,
        ok_signals={"sites": isinstance(sites, list) and len(sites) > 0},
        warn_signals={"functions_present": functions.ok or bool(functions.stdout.strip())},
        fail_signals={},
        info={
            "sites": len(sites) if isinstance(sites, list) else 0,
            "forms": "manual_followup",
        },
        summary_pass="Public site/function exposure inventoried.",
        summary_gap="Review forms, functions, and password-protection needs.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "netlify-data-surfaces"
    status = run_cmd(["netlify", "status"])
    identity = "identity" in status.stdout.lower()
    return passed(
        cid,
        "Netlify identity/blobs/integration leads.",
        identity=identity,
        blobs="manual_followup",
        integrations="manual_followup",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "netlify-residency-regions"
    sites = _json(["netlify", "sites:list", "--json"]) or []
    if not sites:
        return gap(cid, "No sites listed for CDN/residency follow-up.")
    return passed(
        cid,
        "Sites listed; CDN is global by default — document processing region needs.",
        cdn="global_edge",
        processing_settings="manual_followup",
        sites=len(sites) if isinstance(sites, list) else 0,
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    # Skip `netlify env:list` (may include values). Audit repo env-name usage only.
    return audit_env_usage_hygiene(
        "netlify-secrets-hygiene",
        root=scan_root(),
        surface="netlify_env_usage",
        platform_name_inventory={"cli_env_dump": "skipped_values_may_leak", "values_read": False},
    )


HANDLERS = {
    "netlify-access-review": _access_review,
    "netlify-encryption-logging": _encryption_logging,
    "netlify-network-exposure": _network,
    "netlify-data-surfaces": _data_surfaces,
    "netlify-residency-regions": _residency,
    "netlify-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("netlify", out_dir)
