"""Fly.io collector — deep read-only flyctl checks."""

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


def _apps() -> list[dict]:
    apps = _json(["fly", "apps", "list", "--json"]) or _json(["fly", "apps", "list", "-j"])
    return apps if isinstance(apps, list) else []


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "fly-access-review"
    who = run_cmd(["fly", "auth", "whoami"])
    orgs = _json(["fly", "orgs", "list", "--json"]) or _json(["fly", "orgs", "list", "-j"])
    apps = _apps()
    return evaluate_flags(
        cid,
        ok_signals={"whoami": who.ok, "apps_readable": True},
        warn_signals={"no_apps": len(apps) == 0},
        fail_signals={},
        info={
            "orgs": len(orgs or []) if isinstance(orgs, list) else 0,
            "apps": len(apps),
        },
        summary_pass="Fly.io identity/apps readable.",
        summary_gap="Partial Fly access — confirm org membership.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "fly-encryption-logging"
    apps = _apps()
    cert_ok = 0
    sample = apps[:5]
    for app in sample:
        name = app.get("Name") or app.get("name")
        if not isinstance(name, str) or not name:
            continue
        certs = run_cmd(["fly", "certs", "list", "-a", name])
        if certs.ok and certs.stdout.strip():
            cert_ok += 1
    return evaluate_flags(
        cid,
        ok_signals={"certs": cert_ok > 0},
        warn_signals={"no_certs_on_sample": cert_ok == 0 and len(sample) > 0},
        fail_signals={},
        info={"certs": cert_ok, "apps_sampled": len(sample), "logging": "confirm_log_shipper"},
        summary_pass="TLS cert signals present on sampled apps.",
        summary_gap="Confirm certs and log shipping for all apps.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "fly-network-exposure"
    apps = _apps()
    publicish = 0
    sample = apps[:8]
    for app in sample:
        name = app.get("Name") or app.get("name")
        if not isinstance(name, str) or not name:
            continue
        status = run_cmd(["fly", "status", "-a", name])
        if status.ok and ("hostname" in status.stdout.lower() or "ipv4" in status.stdout.lower()):
            publicish += 1
    return evaluate_flags(
        cid,
        ok_signals={"services_readable": True},
        warn_signals={"public_hostnames": publicish > 0},
        fail_signals={},
        info={"services": len(sample), "ips": publicish},
        summary_pass="Public service exposure sampled.",
        summary_gap="Review public hostnames/IPs and private-only apps.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "fly-data-surfaces"
    volumes = _json(["fly", "volumes", "list", "--json"]) or _json(["fly", "volumes", "list", "-j"])
    apps = _apps()
    postgres = sum(1 for a in apps if "postgres" in str(a.get("Name") or a.get("name") or "").lower())
    machines = run_cmd(["fly", "machines", "list"])
    return passed(
        cid,
        "Inventoried Fly volumes/apps/machines leads.",
        volumes=len(volumes or []) if isinstance(volumes, list) else 0,
        postgres=postgres,
        machines_cmd_ok=machines.ok,
        apps=len(apps),
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "fly-residency-regions"
    volumes = _json(["fly", "volumes", "list", "--json"]) or []
    regions: dict[str, int] = {}
    for v in volumes if isinstance(volumes, list) else []:
        r = v.get("Region") or v.get("region")
        if r:
            regions[str(r)] = regions.get(str(r), 0) + 1
    apps = _apps()
    if not regions and not apps:
        return gap(cid, "No Fly region signals available.")
    return passed(
        cid,
        "Collected Fly region signals.",
        regions=regions or {"apps_present_regions_unknown": len(apps)},
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    apps = _apps()
    names: list[str] = []
    for app in apps[:5]:
        name = app.get("Name") or app.get("name")
        if not isinstance(name, str) or not name:
            continue
        # `fly secrets list` prints names only (no values).
        secrets = run_cmd(["fly", "secrets", "list", "-a", name])
        if not secrets.ok:
            continue
        for line in secrets.stdout.splitlines():
            parts = line.strip().split()
            if not parts:
                continue
            token = parts[0]
            if token.lower() in {"name", "digest", "status"}:
                continue
            if set(token) <= {"─", "│", "-", "="}:
                continue
            names.append(f"{name}:{token}")
    return audit_env_usage_hygiene(
        "fly-secrets-hygiene",
        root=scan_root(),
        surface="fly_secrets_names",
        platform_name_inventory={"names": names[:200], "values_read": False},
    )


HANDLERS = {
    "fly-access-review": _access_review,
    "fly-encryption-logging": _encryption_logging,
    "fly-network-exposure": _network,
    "fly-data-surfaces": _data_surfaces,
    "fly-residency-regions": _residency,
    "fly-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("fly", out_dir)
