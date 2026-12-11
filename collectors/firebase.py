"""Firebase collector — deep read-only firebase CLI checks."""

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


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "firebase-access-review"
    projects = run_cmd("firebase projects:list --json")
    data = parse_json(projects.stdout) if projects.ok else None
    result = (data or {}).get("result") if isinstance(data, dict) else data
    active = run_cmd("firebase use")
    apps = run_cmd("firebase apps:list --json")
    apps_data = parse_json(apps.stdout) if apps.ok else None
    app_result = (apps_data or {}).get("result") if isinstance(apps_data, dict) else apps_data
    return evaluate_flags(
        cid,
        ok_signals={"projects": bool(result), "active_project": active.ok or bool(active.stdout.strip())},
        warn_signals={
            "project_count": len(result or []) if isinstance(result, list) else 0,
            "apps": len(app_result or []) if isinstance(app_result, list) else 0,
        },
        fail_signals={},
        summary_pass="Firebase projects/apps readable.",
        summary_gap="Partial Firebase project visibility.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "firebase-encryption-logging"
    # Firebase rides on GCP; capture project and note logging follow-ups.
    use = run_cmd("firebase use")
    return evaluate_flags(
        cid,
        ok_signals={"gcp_backing": True, "project_selected": use.ok or bool(use.stdout.strip())},
        warn_signals={"logging": "confirm_cloud_logging_and_crashlytics"},
        fail_signals={},
        summary_pass="Firebase/GCP-backed encryption assumed; logging follow-up recorded.",
        summary_gap="Confirm Cloud Logging/Crashlytics retention for the Firebase project.",
    )


def _rules(profile: dict, access_ok: bool) -> CheckResult:
    cid = "firebase-security-rules"
    # Look for local rules files relative to CWD — non-destructive.
    from pathlib import Path as P

    candidates = [
        "firestore.rules",
        "storage.rules",
        "database.rules.json",
        "firebase.json",
    ]
    found = {name: P(name).is_file() for name in candidates}
    openish = False
    for rules in ("firestore.rules", "storage.rules"):
        path = P(rules)
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            if "allow read, write: if true" in text.replace(" ", "") or "allow read, write: if true" in text:
                openish = True
            if "allow read, write: if true" in text or "allow read, write : if true" in text:
                openish = True
            if "if true" in text and "allow read" in text:
                openish = True
    return evaluate_flags(
        cid,
        ok_signals={
            "firestore_rules": found.get("firestore.rules", False),
            "storage_rules": found.get("storage.rules", False),
        },
        warn_signals={"missing_firebase_json": not found.get("firebase.json", False)},
        fail_signals={"open_rules_if_true": openish},
        info={"auth_providers": "manual_followup", "files": found},
        summary_pass="Security rules files present without obvious open-if-true pattern.",
        summary_gap="Rules files missing or incomplete in CWD — pull rules from console/repo.",
        summary_fail="Security rules appear to allow broad if-true access.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "firebase-data-surfaces"
    cfg = Path("firebase.json")
    surfaces = {"firestore": False, "rtdb": False, "storage": False, "functions": False, "hosting": False}
    if cfg.is_file():
        data = parse_json(cfg.read_text(encoding="utf-8")) or {}
        for key in surfaces:
            surfaces[key] = key in data
    apps = run_cmd("firebase apps:list")
    return passed(
        cid,
        "Firebase surface leads from firebase.json / apps list.",
        **surfaces,
        apps_list_ok=apps.ok,
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "firebase-residency-regions"
    use = run_cmd("firebase use")
    # Locations often require GCP APIs; record project selection.
    if not (use.ok or use.stdout.strip()):
        return gap(cid, "No active Firebase project for location lookup.")
    return passed(
        cid,
        "Project selected; confirm Firestore/Functions locations in console/GCP.",
        locations="manual_followup",
        active_project_output_present=bool(use.stdout.strip()),
    )


def _secrets(profile: dict, access_ok: bool) -> CheckResult:
    # Never `functions:config:get` (values). Audit code/env-name usage only.
    return audit_env_usage_hygiene(
        "firebase-secrets-hygiene",
        root=scan_root(),
        surface="firebase_env_usage",
        platform_name_inventory={"cli_config_dump": "skipped_values_may_leak", "values_read": False},
    )


HANDLERS = {
    "firebase-access-review": _access_review,
    "firebase-encryption-logging": _encryption_logging,
    "firebase-security-rules": _rules,
    "firebase-data-surfaces": _data_surfaces,
    "firebase-residency-regions": _residency,
    "firebase-secrets-hygiene": _secrets,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("firebase", out_dir)
