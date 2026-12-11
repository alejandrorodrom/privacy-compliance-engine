"""Railway collector — deep read-only railway CLI checks."""

from __future__ import annotations

from pathlib import Path

from .base import CheckResult, evaluate_flags, gap, passed, run_cmd, scan_root
from .env_usage import audit_env_usage_hygiene


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "railway-access-review"
    who = run_cmd(["railway", "whoami"])
    status = run_cmd(["railway", "status"])
    return evaluate_flags(
        cid,
        ok_signals={
            "whoami": who.ok,
            "project": status.ok or "project" in status.stdout.lower(),
        },
        warn_signals={"no_environment": "environment" not in status.stdout.lower()},
        fail_signals={},
        info={},
        summary_pass="Railway identity/project link readable.",
        summary_gap="Link a Railway project (`railway link`) for deeper checks.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "railway-encryption-logging"
    domain = run_cmd(["railway", "domain"])
    return evaluate_flags(
        cid,
        ok_signals={"domains": domain.ok or bool(domain.stdout.strip())},
        warn_signals={},
        fail_signals={},
        info={"logs": "confirm_log_retention"},
        summary_pass="Domain/TLS leads present.",
        summary_gap="Confirm HTTPS domains and logging retention.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    cid = "railway-network-exposure"
    status = run_cmd(["railway", "status"])
    public = "http" in status.stdout.lower() or "railway.app" in status.stdout.lower()
    return evaluate_flags(
        cid,
        ok_signals={"status_readable": status.ok or bool(status.stdout.strip())},
        warn_signals={"public_networking": public},
        fail_signals={},
        info={},
        summary_pass="Public networking leads captured.",
        summary_gap="Review TCP proxies and public networking needs.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "railway-data-surfaces"
    services = run_cmd(["railway", "service", "status"])
    volumes = run_cmd(["railway", "volume", "list"])
    return passed(
        cid,
        "Railway service/volume leads.",
        services=services.ok or bool(services.stdout.strip()),
        volumes=volumes.ok or bool(volumes.stdout.strip()),
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "railway-residency-regions"
    status = run_cmd(["railway", "status"])
    if not (status.ok or status.stdout.strip()):
        return gap(cid, "No Railway status output for region hints.")
    return passed(
        cid,
        "Confirm service region in Railway dashboard/CLI meta.",
        regions="manual_followup",
        status_present=True,
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    # Do not run `railway variables` (may dump values). Audit code usage of env names only.
    return audit_env_usage_hygiene(
        "railway-secrets-hygiene",
        root=scan_root(),
        surface="railway_env_usage",
        platform_name_inventory={
            "cli_env_dump": "skipped_values_may_leak",
            "values_read": False,
        },
    )


HANDLERS = {
    "railway-access-review": _access_review,
    "railway-encryption-logging": _encryption_logging,
    "railway-network-exposure": _network,
    "railway-data-surfaces": _data_surfaces,
    "railway-residency-regions": _residency,
    "railway-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("railway", out_dir)
