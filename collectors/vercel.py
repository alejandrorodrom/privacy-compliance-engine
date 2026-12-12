"""Vercel collector — thin CLI probes; deepen via official MCP after access_ok."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import (
    CheckResult,
    evaluate_flags,
    needs_manual,
    passed,
    parse_json,
    run_cmd,
    scan_root,
    tooling_incomplete,
)
from .env_usage import audit_env_usage_hygiene


def _json(args: list[str]) -> Any:
    res = run_cmd(args, allow_npx=True, timeout=30)
    if not res.ok:
        return None
    return parse_json(res.stdout)


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "vercel-access-review"
    who = run_cmd(["vercel", "whoami"], allow_npx=True, timeout=30)
    return evaluate_flags(
        cid,
        ok_signals={"whoami": who.ok},
        warn_signals={},
        fail_signals={},
        info={"note": who.note or f"exit:{who.exit_code}", "deepen_via": "vercel_mcp"},
        summary_pass="Vercel CLI session readable — deepen project/deploy evidence via Vercel MCP when available.",
        summary_gap="Partial Vercel access — renew `vercel login` or connect https://mcp.vercel.com.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "vercel-encryption-logging"
    return tooling_incomplete(
        cid,
        "Thin collector: TLS is default on Vercel; deepen log drains / runtime logs via Vercel MCP "
        "(access OK ≠ coverage).",
        deepen_via="vercel_mcp",
        follow_up="Use Vercel MCP to list deployments/logs when connected.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "vercel-network-exposure"
    projects = _json(["vercel", "project", "ls", "--json"]) or _json(["vercel", "ls", "--json"])
    count = len(projects) if isinstance(projects, list) else 0
    if count:
        return passed(
            cid,
            "Listed Vercel projects (public surface leads). Deepen with MCP for domains/protections.",
            projects=count,
            deepen_via="vercel_mcp",
        )
    return tooling_incomplete(
        cid,
        "Could not list projects via thin CLI — deepen via Vercel MCP (not a product gap).",
        deepen_via="vercel_mcp",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "vercel-data-surfaces"
    return tooling_incomplete(
        cid,
        "Thin collector after whoami: inventory projects/storage via Vercel MCP — not a product gap.",
        deepen_via="vercel_mcp",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "vercel-residency-regions"
    return tooling_incomplete(
        cid,
        "Region/edge localization needs MCP deepen after access_ok (collector limit, not product gap).",
        deepen_via="vercel_mcp",
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "vercel-secrets-hygiene"
    root = scan_root()
    if root is None:
        return needs_manual(cid, "No scan root for env usage hygiene.")
    return audit_env_usage_hygiene(cid, root=root, surface="vercel")


HANDLERS = {
    "vercel-access-review": _access_review,
    "vercel-encryption-logging": _encryption_logging,
    "vercel-network-exposure": _network,
    "vercel-data-surfaces": _data_surfaces,
    "vercel-residency-regions": _residency,
    "vercel-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("vercel", out_dir)
