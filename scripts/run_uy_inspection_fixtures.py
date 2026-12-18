#!/usr/bin/env python3
"""Run UY-* inspection-check validation and optionally apply results to uy-privacy.json.

Three validations:
  1. Synthetic +/-/edge fixtures: contract of each check.
  2. Own realistic trees (uy_realistic_trees): detectors must pass on both good
     trees (Python/Flask/Terraform and TypeScript/Express/Prisma/CloudFormation),
     never pass on bad trees, never decide on the neutral tree.
  3. Independent trees written for other countries' harnesses (CO, EC, MX, BR):
     a false fail on a foreign good tree or a decision on a foreign neutral tree
     demotes the detector. A pass on a foreign good tree or a fail on a foreign
     bad tree is independent confirmation.

The own trees were written alongside the detectors, so discriminating on them is
not enough: technical_coverage_status is `partially_verified` only with (2) AND
independent confirmation in (3); otherwise `pending`. Never `verified`.
review_status is never changed.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections import Counter
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from engine_paths import resolve_engine_root  # noqa: E402
from uy_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402
from uy_realistic_trees import (  # noqa: E402
    BAD_MUST_FAIL,
    BAD_TREES,
    GOOD_TREES,
    MIXED_MUST_BE_REVIEW,
    TREES,
)

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "uy-privacy.json"
REPORT = ROOT / "registry" / "sources" / "uy-privacy-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v8-uy-fixtures-coverage-2026-12-17"
PRIOR_VERSION = "research-v7-uy-inspection-checks-2026-12-17"

FOREIGN_TREE_LIBS = ("co_realistic_trees", "ec_realistic_trees", "mx_realistic_trees", "br_realistic_trees")


def foreign_trees() -> dict[str, dict[str, str]]:
    """Realistic trees written for other countries' harnesses (read-only)."""
    out: dict[str, dict[str, str]] = {}
    for lib in FOREIGN_TREE_LIBS:
        try:
            mod = importlib.import_module(lib)
        except ImportError:
            continue
        for attr in ("GOOD", "GOOD_ALT", "BAD", "BAD_ALT", "NEUTRAL", "MIXED"):
            tree = getattr(mod, attr, None)
            if isinstance(tree, dict) and tree:
                out[f"{lib.split('_')[0]}:{attr.lower()}"] = tree
    return out


def cross_check_report() -> dict:
    trees = foreign_trees()
    verdicts = {
        name: {cid: DETECTORS[cid](files)["verdict"] for cid in sorted(DETECTORS)}
        for name, files in trees.items()
    }
    demoted: dict[str, list[str]] = {}
    confirmed: dict[str, list[str]] = {}
    for name, row in verdicts.items():
        kind = name.split(":")[1]
        for cid, verdict in row.items():
            if kind.startswith("good") and verdict == "fail":
                demoted.setdefault(cid, []).append(f"{name} fail")
            elif kind == "neutral" and verdict in {"pass", "fail"}:
                demoted.setdefault(cid, []).append(f"{name} {verdict}")
            elif kind.startswith("good") and verdict == "pass":
                confirmed.setdefault(cid, []).append(f"{name} pass")
            elif kind.startswith("bad") and verdict == "fail":
                confirmed.setdefault(cid, []).append(f"{name} fail")
    return {
        "trees": sorted(trees),
        "verdicts": verdicts,
        "demoted": demoted,
        "confirmed": confirmed,
    }


def realistic_report() -> dict:
    cross = cross_check_report()
    verdicts = {
        tree: {cid: DETECTORS[cid](files)["verdict"] for cid in sorted(DETECTORS)}
        for tree, files in TREES.items()
    }
    violations: list[str] = []
    discriminating: dict[str, bool] = {}
    for cid in sorted(DETECTORS):
        problems: list[str] = []
        goods = {t: verdicts[t][cid] for t in GOOD_TREES}
        bads = {t: verdicts[t][cid] for t in BAD_TREES}
        for tree, v in goods.items():
            if v != "pass":
                problems.append(f"{tree} tree expected pass, got {v}")
        for tree, v in bads.items():
            if v == "pass":
                problems.append(f"{tree} tree falsely passed")
            if cid in BAD_MUST_FAIL and v != "fail":
                problems.append(f"{tree} tree expected fail, got {v}")
        neutral, mixed = verdicts["neutral"][cid], verdicts["mixed"][cid]
        if neutral not in {"requires_review", "not_applicable"}:
            problems.append(f"neutral tree decided ({neutral})")
        if cid in SIGNAL_ONLY and "fail" in {*goods.values(), *bads.values(), neutral, mixed}:
            problems.append("signal-only check emitted fail")
        if cid in MIXED_MUST_BE_REVIEW and mixed != "requires_review":
            problems.append(f"mixed tree expected requires_review, got {mixed}")
        if cid in cross["demoted"]:
            problems.append(f"foreign tree demoted ({', '.join(cross['demoted'][cid])})")
        violations.extend(f"{cid}: {p}" for p in problems)
        discriminating[cid] = not problems
    return {
        "verdicts": verdicts,
        "discriminating": discriminating,
        "independently_confirmed": {cid: cross["confirmed"].get(cid, []) for cid in sorted(DETECTORS)},
        "violations": violations,
        "passed": not violations,
        "tree_files": {name: sorted(files) for name, files in TREES.items()},
        "foreign_cross_check": {
            "trees_checked": cross["trees"],
            "demoted": cross["demoted"],
        },
    }


def reassess_scanner_coverage(data: dict, realistic: dict | None = None) -> dict[str, str]:
    """obligation_id -> technical_coverage_status. Never verified."""
    realistic = realistic or realistic_report()
    disc = realistic["discriminating"]
    confirmed = realistic["independently_confirmed"]
    check_by_control: dict[str, list[str]] = {}
    for check in data.get("inspection_checks") or []:
        check_by_control.setdefault(check["control_id"], []).append(check["check_id"])
    out: dict[str, str] = {}
    for obl in data.get("obligations") or []:
        ids = check_by_control.get(obl["id"], [])
        ok = bool(ids) and all(disc.get(c, False) and confirmed.get(c) for c in ids)
        out[obl["id"]] = "partially_verified" if ok else "pending"
    return out


def pending_reasons(data: dict, realistic: dict) -> dict[str, str]:
    disc = realistic["discriminating"]
    confirmed = realistic["independently_confirmed"]
    out: dict[str, str] = {}
    for check in data.get("inspection_checks") or []:
        cid = check["check_id"]
        if not disc.get(cid, False):
            out[check["control_id"]] = f"{cid}: does not discriminate on the own realistic trees"
        elif not confirmed.get(cid):
            out[check["control_id"]] = f"{cid}: no independent confirmation on CO/EC/MX/BR trees"
    return out


def apply_results(report: dict, realistic: dict) -> None:
    data = json.loads(MODULE.read_text(encoding="utf-8"))
    assert data.get("review_status") == "unverified"
    by_check: dict[str, list] = {}
    for row in report["rows"]:
        by_check.setdefault(row["check_id"], []).append(row)

    missing = []
    for check in data.get("inspection_checks") or []:
        cid = check["check_id"]
        if cid not in DETECTORS or cid not in FIXTURES:
            missing.append(cid)
            continue
        rows = by_check.get(cid) or []
        passed = bool(rows) and all(r["ok"] for r in rows)
        check["validation_status"] = "executable"
        check["fixture_plan"].update(
            {"status": "passed" if passed else "failed", "defined": True, "executed": True, "passed": passed}
        )
        notes = check["notes"].replace(" Fixtures definidos y no ejecutados.", "")
        tag = f"Fixtures ejecutados {TODAY} (sintéticos + árboles realistas propios y de CO/EC/MX/BR; no es certificación)."
        check["notes"] = notes if tag in notes else f"{notes} {tag}"
    if missing:
        raise SystemExit(f"Checks sin detector/fixture: {missing}")

    coverage_map = reassess_scanner_coverage(data, realistic)
    for obl in data["obligations"]:
        obl["technical_coverage_status"] = coverage_map[obl["id"]]
    coverage = dict(Counter(coverage_map.values()))
    partial = coverage.get("partially_verified", 0)
    pending = coverage.get("pending", 0)
    reasons = pending_reasons(data, realistic)
    all_passed = report["passed"] and not report["failed_checks"] and realistic["passed"]
    n_checks = report["check_count"]

    data["version"] = VERSION
    data["review_status"] = "unverified"
    data["requirements_status_note"] = (
        f"Inventario tech-scope (39 controles). Evidencias cotejadas. {n_checks} checks UY-* executable; "
        f"fixtures sintéticos y árboles realistas ejecutados {TODAY}. Cobertura de escáner derivada: "
        f"{partial} partial / {pending} pending / 0 verified. review_status=unverified."
    )
    data["mapping_policy"]["inspection_checks"] = (
        f"{n_checks} UY-* executable after synthetic fixtures + own realistic trees + independent "
        "CO/EC/MX/BR trees; one per tech_* obligation; not copied from other countries; "
        "not a product certificate; scanner coverage derived, never verified"
    )
    data["disclaimer"] = (
        f"Research module ({VERSION}). Unverified. Not legal advice. Not a certification. "
        "Tech-scope investigation aids only. UY-* checks are executable investigation patterns "
        "validated on synthetic and sample trees only. Scanner coverage is partial or pending, "
        "never a certificate. Verify against official texts."
    )

    cov = data["coverage_model"]
    cov["gapfill_pass"] = f"uy-fixtures-derived-coverage-{TODAY}"
    cov.setdefault("semantic_dimensions", {})["technical_coverage_status"] = (
        f"Cuánto puede ver el escáner por control. Derivado {TODAY}: partially_verified solo si el "
        "detector discrimina en los dos árboles propios (Python/Flask/Terraform y "
        "TypeScript/Express/Prisma/CloudFormation), no decide en el neutro, no da falsos fail en "
        "árboles ajenos y además acierta en al menos un árbol escrito para otro país (CO/EC/MX/BR). "
        "Sin esa confirmación independiente queda pending. Ningún verified."
    )

    log = data["catalogue_changelog"]
    log["fixtures_at"] = TODAY
    log["scanner_coverage_at"] = TODAY
    log["fixtures_prior_version"] = PRIOR_VERSION
    log["fixtures_decision"] = (
        f"{n_checks} UY-* executable; {report['case_count']} casos sintéticos + 6 árboles propios + "
        f"cruce CO/EC/MX/BR; failed={report['failed_checks']}; coverage={coverage}. "
        "review_status unchanged."
    )
    log["priority_next"] = [
        "recheck_res24_adaptation_deadline_2027_05_18",
        "test_detectors_on_real_uruguayan_repositories",
        "verify_decreto_276_025_ai_definition",
        "human_review_status_promotion_separate",
    ]

    val = data["validation"]
    val.update(
        {
            "checked_at": TODAY,
            "notes": (
                f"v8 {TODAY}. 39 obligaciones; {n_checks} UY-* / {report['case_count']} casos sintéticos + "
                f"árboles realistas passed={realistic['passed']}. Escáner derivado: {coverage}. "
                "review_status=unverified. No certificación."
            ),
            "coverage_note": (
                f"Tech-scope Ley 18.331 y normas uruguayas. {n_checks} UY-* executable. Escáner derivado: "
                f"{partial} partially_verified / {pending} pending / 0 verified. No es certificación."
            ),
            "counts_from_technical_coverage_status": coverage,
            "inspection_checks_count": len(data["inspection_checks"]),
            "inspection_checks_status": "executable" if all_passed else "specification_only_not_executable",
            "fixtures_status": "passed" if all_passed else "failed",
            "obligations_with_specified_checks": len({c["control_id"] for c in data["inspection_checks"]}),
        }
    )
    tcp = val.setdefault("technical_coverage_pass", {})
    tcp.update(
        {
            "version": VERSION,
            "counts": coverage,
            "all_controls_fully_covered": False,
            "pending_or_partial": [oid for oid, st in coverage_map.items() if st != "verified"],
            "pending_reasons": reasons,
            "note": (
                f"Cobertura derivada {TODAY}: discriminación en árboles propios + confirmación en árboles "
                "independientes de CO/EC/MX/BR. Los controles propios de Uruguay sin equivalente en esos "
                "árboles (p. ej. art. 15 en revisión, art. 22, Res. 23/026) quedan pending aunque discriminen."
            ),
        }
    )
    if isinstance(val.get("normative_evidence_pass"), dict):
        val["normative_evidence_pass"]["version"] = VERSION
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Write results into uy-privacy.json")
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all(check_ids)
    realistic = realistic_report()
    coverage_map = reassess_scanner_coverage(module, realistic)
    report.update(
        {
            "module_id": "uy-privacy",
            "checked_at": TODAY,
            "missing_detectors": missing,
            "extra_detectors": extra,
            "realistic_trees": realistic,
            "scanner_reassessment": {
                "counts": dict(Counter(coverage_map.values())),
                "pending_reasons": pending_reasons(module, realistic),
            },
            "note": "Synthetic + realistic fixture harness for UY-* checks. Not legal advice, not certification.",
        }
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        f"checks={report['check_count']} cases={report['case_count']} "
        f"synthetic_passed={report['passed']} realistic_passed={realistic['passed']}"
    )
    print("coverage", dict(Counter(coverage_map.values())))
    for v in realistic["violations"]:
        print(f"  violation {v}")
    if missing:
        print("missing_detectors", missing)
    if extra:
        print("extra_detectors", extra)
    if missing or report["failed_checks"] or not realistic["passed"]:
        for row in report["rows"]:
            if not row["ok"]:
                print(f"  {row['check_id']} {row['case']}: verdict={row['verdict']} reason={row['reason']}")
        return 1
    if args.apply:
        apply_results(report, realistic)
        print("applied", MODULE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
