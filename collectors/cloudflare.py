"""Cloudflare collector — wrangler session only (never reads env tokens)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import CheckResult, evaluate_flags, needs_manual, passed, redact, run_cmd


def _whoami() -> dict[str, Any]:
    wr = run_cmd(["wrangler", "whoami"])
    if wr.binary_missing:
        wr = run_cmd(["npx", "wrangler", "whoami"], allow_npx=True, timeout=15)
    return {
        "wrangler_ok": wr.ok,
        "wrangler_note": wr.note or f"exit:{wr.exit_code}",
        "stdout_redacted": redact(wr.stdout)[:500],
    }


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-access-review"
    who = _whoami()
    return evaluate_flags(
        cid,
        ok_signals={"whoami": who["wrangler_ok"]},
        warn_signals={},
        fail_signals={},
        info={"api_token_env": "never_read", "wrangler_note": who["wrangler_note"]},
        summary_pass="Cloudflare wrangler session readable.",
        summary_gap="Partial Cloudflare access — renew `wrangler login` (no API tokens via env).",
    )


def _encryption(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-encryption-tls"
    return needs_manual(
        cid,
        "TLS/SSL zone settings require dashboard or authenticated API outside env tokens — manual follow-up.",
        policy="no_env_token_reads",
        follow_up="Confirm SSL mode and Always Use HTTPS per zone in the Cloudflare dashboard.",
    )


def _logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-logging-audit"
    return needs_manual(
        cid,
        "Logpush/audit APIs are not probed via environment tokens.",
        policy="no_env_token_reads",
        follow_up="Confirm Logpush jobs and audit log retention in the dashboard.",
    )


def _waf(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-waf-dlp"
    return needs_manual(
        cid,
        "WAF/Access/Zero Trust posture is dashboard follow-up (no env API token reads).",
        policy="no_env_token_reads",
        follow_up="Review WAF packages, Access apps, and DLP settings manually.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-data-surfaces"
    counts = {"workers": 0, "kv": 0, "r2": 0, "d1": 0}
    for key, cmd in (
        ("workers", ["wrangler", "deployments", "list"]),
        ("kv", ["wrangler", "kv", "namespace", "list"]),
        ("r2", ["wrangler", "r2", "bucket", "list"]),
        ("d1", ["wrangler", "d1", "list"]),
    ):
        res = run_cmd(cmd, allow_npx=False, timeout=12)
        if res.ok and res.stdout.strip():
            counts[key] = 1
    return passed(
        cid,
        "Inventoried Cloudflare surfaces via wrangler (presence leads only).",
        counts=counts,
        note="No API tokens are read from the process environment.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-residency-regions"
    return needs_manual(
        cid,
        "Zone/residency listing needs dashboard follow-up without env API tokens.",
        regional_services="manual_followup",
        policy="no_env_token_reads",
    )


def _bot(profile: dict, access_ok: bool) -> CheckResult:
    cid = "cloudflare-bot-privacy"
    return needs_manual(
        cid,
        "Bot Fight Mode / Turnstile require dashboard follow-up (no env token reads).",
        policy="no_env_token_reads",
    )


HANDLERS = {
    "cloudflare-access-review": _access_review,
    "cloudflare-encryption-tls": _encryption,
    "cloudflare-logging-audit": _logging,
    "cloudflare-waf-dlp": _waf,
    "cloudflare-data-surfaces": _data_surfaces,
    "cloudflare-residency-regions": _residency,
    "cloudflare-bot-privacy": _bot,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("cloudflare", out_dir)
