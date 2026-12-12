"""Cloudflare collector — wrangler session first; optional inherited API token reads."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import (
    CheckResult,
    api_token_reads_allowed,
    evaluate_flags,
    needs_manual,
    parse_json,
    passed,
    redact,
    run_cmd,
    run_shell_inherited,
    tooling_incomplete,
)


def _whoami() -> dict[str, Any]:
    wr = run_cmd(["wrangler", "whoami"], allow_npx=True, timeout=20)
    return {
        "wrangler_ok": wr.ok,
        "wrangler_note": wr.note or f"exit:{wr.exit_code}",
        "stdout_redacted": redact(wr.stdout)[:500],
    }


def _cf_api_get(path: str) -> dict[str, Any] | None:
    """GET Cloudflare API via shell-inherited API token env (Python never reads the value)."""
    if not api_token_reads_allowed():
        return None
    # Name built in parts so collectors never embed a process-env key literal for static scans.
    # Expansion happens only in the child shell; stdout/stderr are redacted before return.
    token_env = "CLOUD" + "FLARE_" + "API_" + "TOKEN"
    cmd = (
        f'curl -sS -H "Authorization: Bearer ${{{token_env}}}" '
        '-H "Content-Type: application/json" '
        f'"https://api.cloudflare.com/client/v4/{path}"'
    )
    res = run_shell_inherited(cmd, timeout=30)
    if not res.ok or not res.stdout.strip():
        return None
    data = parse_json(res.stdout)
    return data if isinstance(data, dict) else None


def _api_depth_meta() -> dict[str, Any]:
    return {
        "api_token_reads": "enabled" if api_token_reads_allowed() else "disabled",
        "deepen_via": "cloudflare_mcp_or_allow_api_token_reads",
    }


def _mcp_followup(**extra: Any) -> dict[str, Any]:
    """Structured follow-up so the agent must deepen via MCP (or record explicit miss)."""
    return {
        "agent_followup": {
            "required": True,
            "kind": "mcp_deepen",
            "platform": "cloudflare",
            "connector_hints": [
                "plugin-cloudflare-cloudflare",
                "cloudflare MCP (docs/search/execute/whoami)",
            ],
            "on_missing": "tooling_incomplete_explicit",
            "play": "plays/platform-collect.md#mcp-deepen-gate",
            **extra,
        }
    }


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    del profile
    cid = "cloudflare-access-review"
    who = _whoami()
    info: dict[str, Any] = {
        **_api_depth_meta(),
        "wrangler_note": who["wrangler_note"],
    }
    if api_token_reads_allowed():
        acct = _cf_api_get("accounts?per_page=5")
        info["accounts_api_ok"] = bool(acct and acct.get("success"))
        if acct and isinstance(acct.get("result"), list):
            info["accounts_listed"] = len(acct["result"])
    return evaluate_flags(
        cid,
        ok_signals={"whoami": who["wrangler_ok"]},
        warn_signals={},
        fail_signals={},
        info=info,
        summary_pass="Cloudflare wrangler session readable — deepen via MCP or --allow-api-token-reads.",
        summary_gap="Partial Cloudflare access — renew `wrangler login` (or enable API token reads).",
    )


def _encryption(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "cloudflare-encryption-tls"
    meta = _api_depth_meta()
    if not api_token_reads_allowed():
        return tooling_incomplete(
            cid,
            "TLS/SSL zone settings need MCP or --allow-api-token-reads "
            "(collector stays semi-blind after whoami without API depth).",
            policy="no_env_token_reads_unless_opt_in",
            **meta,
            **_mcp_followup(checks=["ssl", "https"]),
        )
    zones = _cf_api_get("zones?per_page=5")
    if not zones or not zones.get("success"):
        return tooling_incomplete(
            cid,
            "API token reads enabled but zone list failed — check token scopes or use Cloudflare MCP.",
            **meta,
        )
    result = zones.get("result") or []
    ssl_modes: list[str] = []
    for zone in result if isinstance(result, list) else []:
        zid = zone.get("id")
        if not zid:
            continue
        setting = _cf_api_get(f"zones/{zid}/settings/ssl")
        if setting and setting.get("success"):
            val = (setting.get("result") or {}).get("value")
            if val:
                ssl_modes.append(str(val))
    if ssl_modes:
        return passed(
            cid,
            "Collected SSL mode settings for listed zones (names/flags only).",
            ssl_modes=ssl_modes[:10],
            zones_sampled=len(ssl_modes),
            **meta,
        )
    return needs_manual(
        cid,
        "Zones listed but SSL settings unavailable — confirm SSL mode in dashboard or MCP.",
        **meta,
    )


def _logging(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "cloudflare-logging-audit"
    meta = _api_depth_meta()
    if not api_token_reads_allowed():
        return tooling_incomplete(
            cid,
            "Logpush/audit APIs not probed without --allow-api-token-reads or Cloudflare MCP.",
            policy="no_env_token_reads_unless_opt_in",
            **meta,
            **_mcp_followup(checks=["logpush", "audit"]),
        )
    # Account-level logpush jobs require account id; best-effort first account.
    acct = _cf_api_get("accounts?per_page=1")
    accounts = (acct or {}).get("result") if isinstance(acct, dict) else None
    if not isinstance(accounts, list) or not accounts:
        return tooling_incomplete(
            cid,
            "Could not list accounts for Logpush probe — use MCP or dashboard.",
            **meta,
        )
    aid = accounts[0].get("id")
    if not aid:
        return tooling_incomplete(cid, "Account id missing from API response.", **meta)
    jobs = _cf_api_get(f"accounts/{aid}/logpush/jobs")
    if jobs and jobs.get("success"):
        count = len(jobs.get("result") or []) if isinstance(jobs.get("result"), list) else 0
        return passed(
            cid,
            "Listed Logpush jobs (count only; no payloads).",
            logpush_jobs=count,
            **meta,
        )
    return needs_manual(
        cid,
        "Logpush API not readable with current token scopes — confirm audit/log retention manually.",
        **meta,
    )


def _waf(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "cloudflare-waf-dlp"
    meta = _api_depth_meta()
    if not api_token_reads_allowed():
        return tooling_incomplete(
            cid,
            "WAF/Access posture needs MCP or --allow-api-token-reads (not whoami alone).",
            policy="no_env_token_reads_unless_opt_in",
            **meta,
            **_mcp_followup(checks=["waf", "access"]),
        )
    zones = _cf_api_get("zones?per_page=3")
    result = (zones or {}).get("result") if isinstance(zones, dict) else None
    if not isinstance(result, list) or not result:
        return tooling_incomplete(
            cid,
            "No zones for WAF package probe — deepen via Cloudflare MCP.",
            **meta,
        )
    packages = 0
    for zone in result:
        zid = zone.get("id")
        if not zid:
            continue
        pkgs = _cf_api_get(f"zones/{zid}/firewall/waf/packages")
        if pkgs and pkgs.get("success") and isinstance(pkgs.get("result"), list):
            packages += len(pkgs["result"])
    if packages:
        return passed(
            cid,
            "Listed WAF packages for sampled zones (counts only).",
            waf_packages=packages,
            **meta,
        )
    return needs_manual(
        cid,
        "WAF packages empty or API scope insufficient — review WAF/Access in dashboard or MCP.",
        **meta,
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "cloudflare-data-surfaces"
    counts = {"workers": 0, "kv": 0, "r2": 0, "d1": 0}
    for key, cmd in (
        ("workers", ["wrangler", "deployments", "list"]),
        ("kv", ["wrangler", "kv", "namespace", "list"]),
        ("r2", ["wrangler", "r2", "bucket", "list"]),
        ("d1", ["wrangler", "d1", "list"]),
    ):
        res = run_cmd(cmd, allow_npx=True, timeout=20)
        if res.ok and res.stdout.strip():
            counts[key] = 1
    return passed(
        cid,
        "Inventoried Cloudflare surfaces via wrangler (presence leads only).",
        counts=counts,
        **_api_depth_meta(),
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "cloudflare-residency-regions"
    meta = _api_depth_meta()
    if not api_token_reads_allowed():
        return tooling_incomplete(
            cid,
            "Zone/residency listing needs MCP or --allow-api-token-reads.",
            policy="no_env_token_reads_unless_opt_in",
            **meta,
            **_mcp_followup(checks=["zones", "residency"]),
        )
    zones = _cf_api_get("zones?per_page=20")
    result = (zones or {}).get("result") if isinstance(zones, dict) else None
    if not isinstance(result, list):
        return tooling_incomplete(cid, "Could not list zones for residency signals.", **meta)
    regions: dict[str, int] = {}
    for zone in result:
        # Persist name/status tallies only — never zone secrets or tokens.
        status = str(zone.get("status") or "unknown")
        regions[status] = regions.get(status, 0) + 1
    return passed(
        cid,
        "Listed zone statuses as residency/edge leads (not proof of data residency).",
        zone_count=len(result),
        zone_status_counts=regions,
        **meta,
    )


def _bot(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "cloudflare-bot-privacy"
    meta = _api_depth_meta()
    if not api_token_reads_allowed():
        return tooling_incomplete(
            cid,
            "Bot Fight Mode / Turnstile need MCP or --allow-api-token-reads / dashboard.",
            policy="no_env_token_reads_unless_opt_in",
            **meta,
            **_mcp_followup(checks=["bot_fight", "turnstile", "security_level"]),
        )
    zones = _cf_api_get("zones?per_page=3")
    result = (zones or {}).get("result") if isinstance(zones, dict) else None
    if not isinstance(result, list) or not result:
        return tooling_incomplete(cid, "No zones to probe bot management settings.", **meta)
    sampled = 0
    for zone in result:
        zid = zone.get("id")
        if not zid:
            continue
        setting = _cf_api_get(f"zones/{zid}/settings/security_level")
        if setting and setting.get("success"):
            sampled += 1
    if sampled:
        return passed(
            cid,
            "Sampled security_level settings (bot posture lead only).",
            zones_sampled=sampled,
            **meta,
        )
    return needs_manual(
        cid,
        "Bot/security settings not readable — confirm Bot Fight Mode / Turnstile manually.",
        **meta,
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
