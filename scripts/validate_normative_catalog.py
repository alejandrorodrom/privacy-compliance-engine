#!/usr/bin/env python3
"""Technical validation of registry catalog entries (not legal validation).

Jurisdiction modules are checked against schemas/jurisdiction-module.schema.json
and the cross-array invariants in docs/jurisdiction-catalogue-standard.md.
Framework modules keep their operational checks. This does not certify compliance.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "registry" / "catalog.json"
REPORT = ROOT / "registry" / "sources" / "validation-report.json"
JURISDICTION_SCHEMA = ROOT / "schemas" / "jurisdiction-module.schema.json"
FRAMEWORKS = ROOT / "registry" / "frameworks"

REQUIRED_COMMON = [
    "id",
    "display_name",
    "type",
    "canonical_url",
    "review_status",
    "redistribution",
    "update_policy",
]

TOP_LEVEL_ORDER = [
    "id",
    "display_name",
    "jurisdiction",
    "type",
    "canonical_url",
    "citation",
    "effective_dates",
    "applicability",
    "review_status",
    "redistribution",
    "update_policy",
    "source_language",
    "version",
    "version_check_url",
    "requirements_status",
    "requirements_status_note",
    "normative_instruments",
    "source_nature_taxonomy",
    "obligations",
    "inspection_checks",
    "intake_prompts",
    "framework_mappings",
    "control_mappings",
    "mapping_policy",
    "out_of_scope_reminders",
    "coverage_model",
    "catalogue_changelog",
    "disclaimer",
    "validation",
]


def jurisdiction_validator():
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:
        raise SystemExit(
            "jsonschema is required to validate jurisdiction modules.\n"
            "python3 -m pip install 'jsonschema>=4.18'"
        ) from exc
    schema = json.loads(JURISDICTION_SCHEMA.read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


def load_framework_control_ids() -> set[str]:
    found: set[str] = set()
    if not FRAMEWORKS.is_dir():
        return found
    for path in sorted(FRAMEWORKS.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        for control in data.get("controls") or []:
            if isinstance(control, dict) and isinstance(control.get("id"), str):
                found.add(control["id"])
    return found


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _schema_errors(validator, data: dict) -> list[str]:
    errors: list[str] = []
    for err in sorted(validator.iter_errors(data), key=lambda item: list(item.path)):
        loc = "/".join(str(part) for part in err.path) or "(root)"
        message = " ".join(err.message.split())
        if len(message) > 300:
            message = message[:297] + "..."
        errors.append(f"schema:{loc}: {message}")
    return errors


def _ids(items: object) -> list[str]:
    found: list[str] = []
    if not isinstance(items, list):
        return found
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            found.append(item["id"])
    return found


def _positive_counts(values: list[object]) -> dict[str, int]:
    return dict(Counter(value for value in values if isinstance(value, str)))


def _expect_equal(errors: list[str], code: str, have: object, want: object) -> None:
    if have != want:
        errors.append(f"{code}:have={have}:want={want}")


def _cross_invariants(data: dict, framework_controls: set[str]) -> list[str]:
    errors: list[str] = []
    if list(data.keys()) != TOP_LEVEL_ORDER:
        errors.append("key_order:" + ",".join(str(key) for key in data.keys()))

    obligations = [item for item in (data.get("obligations") or []) if isinstance(item, dict)]
    obligation_ids = _ids(data.get("obligations"))
    obligation_id_set = set(obligation_ids)
    instrument_ids = set(_ids(data.get("normative_instruments")))

    for instrument in data.get("normative_instruments") or []:
        if not isinstance(instrument, dict):
            continue
        approval = instrument.get("domestic_approval_instrument_id")
        if isinstance(approval, str) and approval not in instrument_ids:
            errors.append(f"unknown_domestic_approval_instrument:{instrument.get('id')}:{approval}")

    seen_refs: dict[str, str] = {}
    natures: list[object] = []
    verifications: list[object] = []
    roles: list[object] = []
    evidence_count = 0
    for obligation in obligations:
        obligation_id = obligation.get("id")
        validation = obligation.get("normative_validation")
        evidence = [item for item in (obligation.get("normative_evidence") or []) if isinstance(item, dict)]
        evidence_count += len(evidence)
        role_counts: Counter[str] = Counter()
        for item in evidence:
            role = item.get("evidence_role")
            if isinstance(role, str):
                role_counts[role] += 1
                roles.append(role)
            ref = item.get("reference_id")
            if isinstance(ref, str):
                if ref in seen_refs:
                    errors.append(f"duplicate_reference_id:{ref}:{seen_refs[ref]}:{obligation_id}")
                else:
                    seen_refs[ref] = str(obligation_id)
            instrument_id = item.get("instrument_id")
            if isinstance(instrument_id, str) and instrument_ids and instrument_id not in instrument_ids:
                errors.append(f"unknown_instrument_id:{obligation_id}:{ref}:{instrument_id}")
            owner = item.get("primary_control_id")
            if isinstance(owner, str) and obligation_id_set and owner not in obligation_id_set:
                errors.append(f"unknown_primary_control_id:{obligation_id}:{ref}:{owner}")
            natures.append(item.get("requirement_nature"))
            verifications.append(item.get("verification_status"))
        if isinstance(validation, dict):
            expected = {
                "reference_count": len(evidence),
                "primary_reference_count": role_counts.get("primary", 0),
                "shared_reference_count": role_counts.get("shared", 0),
                "context_only_reference_count": role_counts.get("context_only", 0),
            }
            for key, want in expected.items():
                if validation.get(key) != want:
                    errors.append(
                        f"normative_validation_mismatch:{obligation_id}:{key}:have={validation.get(key)}:want={want}"
                    )

    reference_ids = set(seen_refs)
    mappings = data.get("framework_mappings")
    mapped_ids: list[str] = []
    if isinstance(mappings, list):
        for row in mappings:
            if not isinstance(row, dict):
                continue
            mapped_ids.append(row.get("obligation_id"))
            for control_id in row.get("control_ids") or []:
                if isinstance(control_id, str) and control_id not in framework_controls:
                    errors.append(f"unknown_framework_control:{row.get('obligation_id')}:{control_id}")
        if len(mapped_ids) != len(set(mapped_ids)) or set(mapped_ids) != obligation_id_set:
            missing = sorted(obligation_id_set - set(mapped_ids))
            extra = sorted(str(item) for item in set(mapped_ids) - obligation_id_set)
            errors.append(
                "framework_mappings_obligation_set:missing="
                + ",".join(missing)
                + ":extra="
                + ",".join(extra)
            )
    if data.get("control_mappings") != data.get("framework_mappings"):
        errors.append("control_mappings_not_alias")

    checks = [item for item in (data.get("inspection_checks") or []) if isinstance(item, dict)]
    checks_by_control: set[str] = set()
    for check in checks:
        control_id = check.get("control_id")
        check_id = check.get("check_id")
        if isinstance(control_id, str):
            checks_by_control.add(control_id)
            if obligation_id_set and control_id not in obligation_id_set:
                errors.append(f"inspection_check_unknown_control:{check_id}:{control_id}")
        for ref in check.get("normative_reference_ids") or []:
            if isinstance(ref, str) and reference_ids and ref not in reference_ids:
                errors.append(f"inspection_check_unknown_reference:{check_id}:{ref}")

    validation = data.get("validation")
    if isinstance(validation, dict):
        if isinstance(validation.get("obligation_ids"), list) and validation["obligation_ids"] != obligation_ids:
            errors.append("validation_obligation_ids_mismatch")
        coverage = _positive_counts([item.get("technical_coverage_status") for item in obligations])
        nature_counts = _positive_counts(natures)
        verification_counts = _positive_counts(verifications)
        role_counts = _positive_counts(roles)
        if "counts_from_technical_coverage_status" in validation:
            _expect_equal(
                errors,
                "counts_from_technical_coverage_status",
                validation.get("counts_from_technical_coverage_status"),
                coverage,
            )
        if "normative_evidence_nature_counts" in validation:
            _expect_equal(
                errors,
                "normative_evidence_nature_counts",
                validation.get("normative_evidence_nature_counts"),
                nature_counts,
            )
        if "normative_evidence_verification_counts" in validation:
            _expect_equal(
                errors,
                "normative_evidence_verification_counts",
                validation.get("normative_evidence_verification_counts"),
                verification_counts,
            )
        if "inspection_checks_count" in validation:
            _expect_equal(errors, "inspection_checks_count", validation.get("inspection_checks_count"), len(checks))
        specified = sum(1 for obligation_id in obligation_ids if obligation_id in checks_by_control)
        if "obligations_with_specified_checks" in validation:
            _expect_equal(
                errors,
                "obligations_with_specified_checks",
                validation.get("obligations_with_specified_checks"),
                specified,
            )
        if "runtime_applicability_defined_count" in validation:
            _expect_equal(
                errors,
                "runtime_applicability_defined_count",
                validation.get("runtime_applicability_defined_count"),
                len(obligations),
            )
        if "runtime_applicability_total_obligations" in validation:
            _expect_equal(
                errors,
                "runtime_applicability_total_obligations",
                validation.get("runtime_applicability_total_obligations"),
                len(obligations),
            )
        coverage_pass = validation.get("technical_coverage_pass")
        if isinstance(coverage_pass, dict) and "counts" in coverage_pass:
            _expect_equal(errors, "technical_coverage_pass.counts", coverage_pass.get("counts"), coverage)
        evidence_pass = validation.get("normative_evidence_pass")
        if isinstance(evidence_pass, dict):
            if "total_evidence_records" in evidence_pass:
                _expect_equal(
                    errors,
                    "normative_evidence_pass.total_evidence_records",
                    evidence_pass.get("total_evidence_records"),
                    evidence_count,
                )
            if "nature_counts" in evidence_pass:
                _expect_equal(
                    errors,
                    "normative_evidence_pass.nature_counts",
                    evidence_pass.get("nature_counts"),
                    nature_counts,
                )
            if "role_counts" in evidence_pass:
                _expect_equal(
                    errors,
                    "normative_evidence_pass.role_counts",
                    evidence_pass.get("role_counts"),
                    role_counts,
                )
    return errors


def validate_jurisdiction(data: dict, validator, framework_controls: set[str]) -> list[str]:
    return _unique(_schema_errors(validator, data) + _cross_invariants(data, framework_controls))


def validate_module(path: Path, kind: str, validator, framework_controls: set[str]) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid_json:{exc.msg}"]
    if not isinstance(data, dict):
        return ["module_not_object"]
    if kind == "jurisdiction":
        return validate_jurisdiction(data, validator, framework_controls)

    errors: list[str] = []
    for key in REQUIRED_COMMON:
        if key not in data:
            errors.append(f"missing:{key}")
    if "disclaimer" not in data and kind != "platform":
        errors.append("missing:disclaimer")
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

    validator = jurisdiction_validator()
    framework_controls = load_framework_control_ids()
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
            errors = validate_module(module_path, kind, validator, framework_controls)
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
        "note": "Technical validation only — not a legal determination. Jurisdiction modules use schemas/jurisdiction-module.schema.json.",
    }
    if args.write_report:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"checked": len(results), "failed": failed}, indent=2))
    if failed:
        for item in results:
            if item["status"] != "fail":
                continue
            print(f"{item['id']}: {len(item['errors'])} errores", file=sys.stderr)
            for err in item["errors"][:8]:
                print(f"  {err}", file=sys.stderr)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
