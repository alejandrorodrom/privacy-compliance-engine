#!/usr/bin/env python3
"""Technical validation of registry catalog entries (not legal validation)."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "registry" / "catalog.json"
REPORT = ROOT / "registry" / "sources" / "validation-report.json"

REQUIRED_COMMON = [
    "id",
    "display_name",
    "type",
    "canonical_url",
    "review_status",
    "redistribution",
    "update_policy",
]


def validate_module(path: Path, kind: str) -> list[str]:
    errors: list[str] = []
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in REQUIRED_COMMON:
        if key not in data:
            errors.append(f"missing:{key}")
    if "disclaimer" not in data and kind != "platform":
        errors.append("missing:disclaimer")
    if kind == "jurisdiction":
        if data.get("type") != "binding":
            errors.append("jurisdiction_must_be_binding")
        if not data.get("citation"):
            errors.append("missing:citation")
        if not data.get("intake_prompts"):
            errors.append("missing:intake_prompts")
        if not data.get("obligations") and data.get("requirements_status") != "backlog":
            errors.append("missing:obligations_or_backlog")
        if not data.get("source_language"):
            errors.append("missing:source_language")
        for rem in data.get("out_of_scope_reminders") or []:
            for key in ("id", "title_es", "summary_es", "citation"):
                if not rem.get(key):
                    errors.append(f"out_of_scope_reminder_missing:{rem.get('id', '?')}:{key}")
                    break
    if kind == "framework":
        if data.get("type") != "guidance":
            errors.append("framework_must_be_guidance")
        if data.get("type") == "binding":
            errors.append("guidance_marked_binding")
        if "baseline" not in data:
            errors.append("missing:baseline")
        if "controls" not in data:
            errors.append("missing:controls")
        if not data.get("citation"):
            errors.append("missing:citation")
        if data.get("tech_scope") or data.get("report_mode") == "point_by_point":
            checks = data.get("tech_checks") or []
            if len(checks) < 10:
                errors.append("tech_scope_framework_needs_tech_checks")
            ctrl_ids = {c.get("id") for c in data.get("controls") or []}
            for chk in checks:
                for key in (
                    "id",
                    "control_id",
                    "title_es",
                    "title_en",
                    "summary_es",
                    "summary_en",
                    "citation",
                    "evidence_kinds",
                ):
                    if not chk.get(key):
                        errors.append(f"tech_check_missing:{chk.get('id', '?')}:{key}")
                        break
                if chk.get("control_id") and chk["control_id"] not in ctrl_ids:
                    errors.append(f"tech_check_unknown_control:{chk.get('id')}:{chk.get('control_id')}")
            for rem in data.get("out_of_scope_reminders") or []:
                for key in ("id", "title_es", "summary_es", "citation"):
                    if not rem.get(key):
                        errors.append(f"out_of_scope_reminder_missing:{rem.get('id', '?')}:{key}")
                        break
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-report", action="store_true", default=True)
    args = parser.parse_args()

    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    results = []
    failed = 0
    for entry in catalog.get("entries", []):
        kind = entry.get("kind")
        if kind == "platform":
            continue
        module_path = ROOT / entry["module_path"]
        item = {"id": entry["id"], "kind": kind, "path": entry["module_path"], "status": "pass", "errors": []}
        if not module_path.exists():
            item["status"] = "fail"
            item["errors"] = ["module_file_missing"]
            failed += 1
        else:
            errors = validate_module(module_path, kind)
            # version freshness hint
            source_meta = ROOT / "registry" / "sources" / entry["id"] / "source.json"
            if entry.get("redistribution") == "link_only":
                item["update_check"] = "link_only"
            elif source_meta.exists():
                item["update_check"] = "current"
            else:
                item["update_check"] = "stale"
            if errors:
                item["status"] = "fail"
                item["errors"] = errors
                failed += 1
        results.append(item)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "failed": failed,
        "results": results,
        "note": "Technical validation only — not a legal determination.",
    }
    if args.write_report:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"checked": len(results), "failed": failed}, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
