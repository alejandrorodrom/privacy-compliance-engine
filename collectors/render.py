"""Render collector — deep read-only render CLI checks."""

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


def _services() -> list[dict]:
    data = _json(["render", "services", "-o", "json"]) or _json(
        ["render", "services", "--output", "json"]
    )
    if isinstance(data, list):
        return [s for s in data if isinstance(s, dict)]
    res = run_cmd(["render", "services"])
    return [{"raw_lines": len(res.stdout.splitlines())}] if res.ok else []


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "render-access-review"
    who = run_cmd(["render", "whoami"])
    return evaluate_flags(
        cid,
        ok_signals={"whoami": who.ok},
        warn_signals={},
        fail_signals={},
        info={"owner_output_present": bool(who.stdout.strip())},
        summary_pass="Render identity readable.",
        summary_gap="Render whoami failed — renew CLI auth.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "render-encryption-logging"
    services = _services()
    https = sum(
        1
        for s in services
        if str(s.get("type") or s.get("serviceType") or "").lower()
        in {"web_service", "web", "static"}
        or s.get("url")
    )
    return evaluate_flags(
        cid,
        ok_signals={"https": https > 0},
        warn_signals={"no_https_services": https == 0 and len(services) > 0},
        fail_signals={},
        info={"https": https, "services": len(services), "logs": "confirm_log_streams"},
        summary_pass="HTTPS service leads present.",
        summary_gap="Confirm TLS and log drains for Render services.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "render-network-exposure"
    services = _services()
    public_services = 0
    private_services = 0
    for s in services:
        stype = str(s.get("type") or s.get("serviceType") or "").lower()
        if "private" in stype:
            private_services += 1
        elif stype:
            public_services += 1
    return evaluate_flags(
        cid,
        ok_signals={"services_readable": len(services) > 0},
        warn_signals={"public_services_present": public_services > 0},
        fail_signals={},
        info={"public_services": public_services, "private_services": private_services},
        summary_pass="Public/private service mix inventoried.",
        summary_gap="Review which services must remain private.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "render-data-surfaces"
    services = _services()
    postgres = _json(["render", "postgres", "-o", "json"]) or _json(
        ["render", "databases", "-o", "json"]
    ) or []
    redis = _json(["render", "redis", "-o", "json"]) or []
    disks = _json(["render", "disks", "-o", "json"]) or []
    return passed(
        cid,
        "Inventoried Render data surfaces.",
        services=len(services),
        postgres=len(postgres) if isinstance(postgres, list) else 0,
        redis=len(redis) if isinstance(redis, list) else 0,
        disks=len(disks) if isinstance(disks, list) else 0,
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "render-residency-regions"
    services = _services()
    regions: dict[str, int] = {}
    for s in services:
        r = s.get("region") or s.get("Region")
        if r:
            regions[str(r)] = regions.get(str(r), 0) + 1
    if not regions:
        return gap(cid, "No region fields parsed from Render services.")
    return passed(cid, "Collected Render region distribution.", regions=regions)


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    # Skip `render env` (may dump values). Audit repo env-name usage only.
    return audit_env_usage_hygiene(
        "render-secrets-hygiene",
        root=scan_root(),
        surface="render_env_usage",
        platform_name_inventory={"cli_env_dump": "skipped_values_may_leak", "values_read": False},
    )


HANDLERS = {
    "render-access-review": _access_review,
    "render-encryption-logging": _encryption_logging,
    "render-network-exposure": _network,
    "render-data-surfaces": _data_surfaces,
    "render-residency-regions": _residency,
    "render-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("render", out_dir)
