#!/usr/bin/env python3
"""Run BR-* inspection-check validation and optionally apply results to br-lgpd.json.

Two independent validations:
  1. Synthetic +/-/edge fixtures: contract of each check (expected_result,
     failure_conditions, finding_policy).
  2. Realistic trees (br_realistic_trees) + foreign-tree cross-check
     (co_realistic_trees, ec_realistic_trees, mx_realistic_trees): detectors
     must discriminate on natural identifiers across Python/Flask/Terraform and
     TypeScript/Express/Prisma/CloudFormation without false fails on foreign
     good trees or decisions on neutral trees.

technical_coverage_status is DERIVED from (2), not hand-listed. It never becomes
`verified`. review_status is never changed.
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

from br_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402
from br_realistic_trees import (  # noqa: E402
    BAD_MUST_FAIL,
    BAD_TREES,
    GOOD_MUST_PASS,
    GOOD_TREES,
    MIXED_MUST_BE_REVIEW,
    TREES,
)
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "br-lgpd.json"
REPORT = ROOT / "registry" / "sources" / "br-lgpd-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v9-br-realistic-patterns-2026-12-17"
PRIOR_VERSION = "research-v8-br-engine-rights-minors-2026-12-17"

FOREIGN_TREE_LIBS = ("co_realistic_trees", "ec_realistic_trees", "mx_realistic_trees")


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
    """BR detectors on independently written foreign trees.

    Demotes a detector if it falsely fails on a foreign good tree or decides on
    a foreign neutral tree.
    """
    trees = foreign_trees()
    verdicts = {
        name: {cid: DETECTORS[cid](files)["verdict"] for cid in sorted(DETECTORS)}
        for name, files in trees.items()
    }
    demoted: dict[str, list[str]] = {}
    notes: list[str] = []
    for name, row in verdicts.items():
        kind = name.split(":")[1]
        for cid, verdict in row.items():
            if kind.startswith("good") and verdict == "fail":
                demoted.setdefault(cid, []).append(f"{name} fail")
            elif kind == "neutral" and verdict in {"pass", "fail"}:
                demoted.setdefault(cid, []).append(f"{name} {verdict}")
            elif kind.startswith("bad") and verdict == "pass":
                notes.append(f"{cid}: {name} pass")
    return {
        "trees": {name: sorted(files) for name, files in trees.items()},
        "verdicts": verdicts,
        "demoted": demoted,
        "bad_tree_passes": notes,
    }


def realistic_report() -> dict:
    """Run every BR-* detector on the realistic trees and judge discrimination."""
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
            if v == "fail":
                problems.append(f"{tree} tree falsely failed")
            if cid in GOOD_MUST_PASS and v != "pass":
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
        discriminating[cid] = (
            not problems
            and cid not in cross["demoted"]
            and (
                all(v == "pass" for v in goods.values())
                or all(v == "fail" for v in bads.values())
            )
        )
    return {
        "verdicts": verdicts,
        "discriminating": discriminating,
        "violations": violations,
        "passed": not violations,
        "tree_files": {name: sorted(files) for name, files in TREES.items()},
        "foreign_cross_check": {
            "trees_checked": sorted(cross["trees"]),
            "demoted": cross["demoted"],
            "bad_tree_passes": cross["bad_tree_passes"],
        },
    }


def reassess_scanner_coverage(data: dict, realistic: dict | None = None) -> dict[str, str]:
    """obligation_id -> technical_coverage_status, derived from realistic validation.

    partially_verified: the obligation's BR check(s) discriminate on EVERY
    independent good tree (or fail on every bad tree), with zero violations and
    zero foreign-tree demotions.
    pending: otherwise (no check, or detector only conclusive on synthetic markers).
    Never verified.
    """
    realistic = realistic or realistic_report()
    disc = realistic["discriminating"]
    check_by_control: dict[str, list[str]] = {}
    for check in data.get("inspection_checks") or []:
        check_by_control.setdefault(check["control_id"], []).append(check["check_id"])
    out: dict[str, str] = {}
    for obl in data.get("obligations") or []:
        ids = check_by_control.get(obl["id"], [])
        out[obl["id"]] = (
            "partially_verified" if ids and all(disc.get(c, False) for c in ids) else "pending"
        )
    return out


def pending_obligation_ids(data: dict, realistic: dict | None = None) -> set[str]:
    return {
        oid
        for oid, status in reassess_scanner_coverage(data, realistic).items()
        if status == "pending"
    }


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
        plan = dict(check.get("fixture_plan") or {})
        plan.update(
            {
                "status": "passed" if passed else "failed",
                "defined": True,
                "executed": True,
                "passed": passed,
            }
        )
        check["fixture_plan"] = plan
        notes = check.get("notes") or ""
        tag = f"Fixtures ejecutados {TODAY} (harness sintético + árvores realistas; no es certificación)."
        notes = (
            notes.replace("Fixtures definidos y no ejecutados.", "")
            .replace("Fixtures ejecutados 2026-12-17 (harness sintético; no es certificación).", "")
            .strip()
        )
        if tag not in notes:
            notes = f"{notes} {tag}".strip()
        check["notes"] = notes
    if missing:
        raise SystemExit(f"Checks sin detector/fixture: {missing}")

    coverage_map = reassess_scanner_coverage(data, realistic)
    for obl in data["obligations"]:
        obl["technical_coverage_status"] = coverage_map[obl["id"]]
    coverage = dict(Counter(coverage_map.values()))
    pending_or_partial = [oid for oid, st in coverage_map.items() if st != "verified"]
    pending_reasons = {
        oid: "detector did not discriminate on both independent realistic trees"
        for oid, st in coverage_map.items()
        if st == "pending"
    }
    all_passed = report["passed"] and not report["failed_checks"] and realistic["passed"]

    data["version"] = VERSION
    data["review_status"] = "unverified"
    data["requirements_status_note"] = (
        "Inventario tech-scope 2026-12-17 (41 controles). Evidencias cotejadas. "
        f"41 checks BR-* executable; fixtures sintéticos y árboles realistas ejecutados {TODAY}. "
        f"Cobertura de escáner derivada: {coverage.get('partially_verified', 0)} partial / "
        f"{coverage.get('pending', 0)} pending / 0 verified. review_status=unverified."
    )
    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        "41 BR-* executable after synthetic fixtures + realistic multi-stack trees; "
        "one per tech_* obligation; not copied from AR/PE/CL/CO/CA; not a product certificate; "
        "scanner coverage derived without verified controls"
    )
    data["mapping_policy"] = mp
    cl = dict(data.get("catalogue_changelog") or {})
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["prior_version"] = PRIOR_VERSION
    cl["decision"] = (
        f"br_realistic_detectors_derived_coverage. {report['check_count']} BR-* executable, "
        f"{report['case_count']} casos sintéticos + 6 árboles realistas + cruce CO/EC/MX, "
        f"failed={report['failed_checks']}; coverage={coverage}. "
        "Reglas br-lgpd acotadas sin afectar otros módulos. review_status unchanged."
    )
    cl["priority_next"] = ["human_review_status_promotion_separate"]
    data["catalogue_changelog"] = cl
    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "br-realistic-detectors-derived-coverage-2026-12-17"
    sem = dict(cov.get("semantic_dimensions") or {})
    sem["technical_coverage_status"] = (
        "Cuánto puede ver el escáner por control. Derivado 2026-12-17 de discriminación "
        "demostrada en dos árboles realistas independientes (Python/Flask/Terraform y "
        "TypeScript/Express/Prisma/CloudFormation) + cruce contra árboles CO/EC/MX: "
        "partial = discrimina sin falsos positivos/negativos; pending = no discrimina; "
        "ningún verified."
    )
    cov["semantic_dimensions"] = sem
    data["coverage_model"] = cov
    data["disclaimer"] = (
        f"Research module ({VERSION}). Unverified. Not legal advice. Not a certification. "
        "Tech-scope investigation aids only. LGPD and conditional ECA Digital privacy signals. "
        "BR-* checks are executable investigation patterns validated on synthetic + realistic "
        "sample trees only. Scanner coverage is partial, never a certificate. Verify against official texts."
    )
    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "official_excerpts_spotverified_2026_12_17_plus_br_realistic_detectors",
            "notes": (
                f"v9 {TODAY}. 41 obligaciones; 122 evidencias verified; "
                f"{report['check_count']} BR-* / {report['case_count']} casos sintéticos + "
                f"árboles realistas passed={realistic['passed']}. "
                f"Escáner derivado: {coverage}. review_status=unverified. No certificación."
            ),
            "coverage_note": (
                "Mapeo técnico sustentado con extractos. 41 BR-* executable con segunda capa "
                "de patrones realistas multi-stack. "
                f"Escáner derivado: {coverage.get('partially_verified', 0)} partially_verified / "
                f"{coverage.get('pending', 0)} pending / 0 verified. No es certificación."
            ),
            "counts_from_technical_coverage_status": coverage,
            "inspection_checks_count": len(data.get("inspection_checks") or []),
            "inspection_checks_status": "executable" if all_passed else "specification_only_not_executable",
            "fixtures_status": "passed" if all_passed else "failed",
            "obligations_with_specified_checks": len(
                {c["control_id"] for c in data.get("inspection_checks") or []}
            ),
        }
    )
    tcp = dict(val.get("technical_coverage_pass") or {})
    tcp.update(
        {
            "version": VERSION,
            "counts": coverage,
            "all_controls_fully_covered": False,
            "pending_or_partial": pending_or_partial,
            "pending_reasons": pending_reasons,
            "note": (
                "Cobertura derivada 2026-12-17 de detección demostrada en dos árboles realistas "
                "independientes + cruce con árboles CO/EC/MX. Los 6 controles antes pending "
                "(bases art. 7º, aviso art. 9º, ADM art. 20, PbD art. 49, ROPA art. 37, saúde "
                "art. 11 §§4–5) suben con patrones realistas propios y sondas anti-falso-positivo. "
                "Ningún control verified."
            ),
        }
    )
    val["technical_coverage_pass"] = tcp
    if isinstance(val.get("normative_evidence_pass"), dict):
        val["normative_evidence_pass"]["version"] = VERSION
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Write results into br-lgpd.json")
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all(check_ids)
    realistic = realistic_report()
    coverage_map = reassess_scanner_coverage(module, realistic)
    report["module_id"] = "br-lgpd"
    report["checked_at"] = TODAY
    report["missing_detectors"] = missing
    report["extra_detectors"] = extra
    report["realistic_trees"] = realistic
    report["scanner_reassessment"] = {
        "counts": dict(Counter(coverage_map.values())),
        "pending_obligation_ids": sorted(
            oid for oid, st in coverage_map.items() if st == "pending"
        ),
        "note": (
            "Derived from discrimination on two independent realistic trees + foreign cross-check; "
            "never verified."
        ),
    }
    report["note"] = (
        "Synthetic + realistic fixture harness for BR-* inspection checks. "
        "Not legal advice, not certification, not a product audit."
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        f"checks={report['check_count']} cases={report['case_count']} "
        f"synthetic_passed={report['passed']} realistic_passed={realistic['passed']}"
    )
    print("coverage", dict(Counter(coverage_map.values())))
    if realistic["violations"]:
        print("realistic_violations:")
        for v in realistic["violations"]:
            print(f"  {v}")
    if missing:
        print("missing_detectors", missing)
    if extra:
        print("extra_detectors", extra)
    if report["failed_checks"] or not realistic["passed"]:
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
