#!/usr/bin/env python3
"""Run executable jurisdiction inspection detectors against a product tree.

Detectors are marker/keyword investigation aids validated on synthetic fixtures.
Verdicts enrich audit drafts; they never alone certify a product or invent gaps.
Never reads secret *values* for cataloguing — skips obvious secret paths and
records only path names + verdict/reason strings.
"""

from __future__ import annotations

import importlib
import json
import re
from pathlib import Path
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

# Module id → fixture-lib module name under scripts/. Only modules whose
# inspection_checks are `executable` (fixtures passed) belong here; packaging
# ships every scripts/*_inspection_fixture_lib.py alongside this runtime.
MODULE_DETECTOR_LIBS: dict[str, str] = {
    "ar-pdpa": "ar_inspection_fixture_lib",
    "br-lgpd": "br_inspection_fixture_lib",
    "ca-pipeda": "ca_inspection_fixture_lib",
    "cl-privacy": "cl_inspection_fixture_lib",
    "co-1581": "co_inspection_fixture_lib",
    "ec-lopdp": "ec_inspection_fixture_lib",
    "eu-gdpr": "eu_inspection_fixture_lib",
    "mx-lfpdppp": "mx_inspection_fixture_lib",
    "uk-gdpr": "uk_inspection_fixture_lib",
    "uy-privacy": "uy_inspection_fixture_lib",
}

# Most conservative first: when several checks share a control_id, the row
# with the lowest rank represents the control (N/A only if every check says so).
_VERDICT_RANK = {"fail": 0, "requires_review": 1, "pass": 2, "not_applicable": 3}

_SECRET_NAME = re.compile(
    r"(?i)(^|/)\.env($|\.)|\.pem$|\.key$|(^|/)id_rsa|(^|/)credentials|"
    r"(^|/)secrets?\.json$|(^|/)service[_-]?account|\.p12$|\.pfx$"
)
# Test/fixture trees carry synthetic markers by design (e.g. `no_pii=True`) and
# would flip blob-wide detectors; they are not product evidence.
_TEST_OR_FIXTURE = re.compile(
    r"(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|testdata)/|"
    r"(^|/)test_[^/]*$|_test\.[a-z]+$|\.(test|spec)\.[a-z]+$|fixture"
)
_TEXT_SUFFIX = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".go",
        ".java",
        ".rb",
        ".php",
        ".rs",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".tf",
        ".md",
        ".sql",
        ".env.example",
        ".html",
        ".css",
        ".txt",
        ".prisma",
        ".graphql",
        ".gql",
        ".cs",
        ".kt",
        ".vue",
        ".svelte",
        ".hcl",
        ".ini",
        ".cfg",
        ".properties",
    }
)


def resolve_code_root(run_dir: Path, explicit: Path | None = None) -> Path | None:
    """Prefer --root; else infer audited repo from privacy-audit/run-* layout."""
    if explicit is not None:
        root = explicit.expanduser().resolve()
        return root if root.is_dir() else None
    run_dir = run_dir.expanduser().resolve()
    if run_dir.parent.name == "privacy-audit":
        candidate = run_dir.parent.parent
        if candidate.is_dir():
            return candidate
    return None


def _inventory_paths(inventory: dict[str, Any], *, limit: int = 120) -> list[str]:
    seen: list[str] = []
    found: set[str] = set()

    def add(path: str) -> None:
        p = str(path).strip().replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        p = p.lstrip("/")
        if not p or p in found:
            return
        found.add(p)
        seen.append(p)

    by_cat = inventory.get("by_category") or {}
    if isinstance(by_cat, dict):
        for entry in by_cat.values():
            if not isinstance(entry, dict):
                continue
            for item in entry.get("top_paths") or []:
                if isinstance(item, dict) and item.get("path"):
                    add(str(item["path"]))
                elif isinstance(item, str):
                    add(item)
    for sig in inventory.get("signals") or []:
        if isinstance(sig, dict) and sig.get("path"):
            add(str(sig["path"]))
    return seen[:limit]


def load_files_for_inspection(
    root: Path,
    inventory: dict[str, Any],
    *,
    max_files: int = 80,
    max_bytes: int = 100_000,
) -> tuple[Files, dict[str, Any]]:
    """Load bounded text samples. Returns (files, meta)."""
    root = root.expanduser().resolve()
    files: Files = {}
    skipped_secret = 0
    skipped_missing = 0
    skipped_binary = 0
    skipped_test_or_fixture = 0
    truncated = 0

    for rel in _inventory_paths(inventory, limit=max_files * 2):
        if len(files) >= max_files:
            break
        if _SECRET_NAME.search(rel):
            skipped_secret += 1
            continue
        if _TEST_OR_FIXTURE.search(rel):
            skipped_test_or_fixture += 1
            continue
        path = root / rel
        if not path.is_file():
            skipped_missing += 1
            continue
        suffix = path.suffix.lower()
        if suffix and suffix not in _TEXT_SUFFIX and path.name not in {".env.example"}:
            # Allow extensionless small text; otherwise skip likely binaries.
            if suffix:
                skipped_binary += 1
                continue
        try:
            raw = path.read_bytes()
        except OSError:
            skipped_missing += 1
            continue
        if b"\x00" in raw[:4096]:
            skipped_binary += 1
            continue
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
            truncated += 1
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            skipped_binary += 1
            continue
        files[rel] = text

    meta = {
        "file_count": len(files),
        "skipped_secret_paths": skipped_secret,
        "skipped_missing": skipped_missing,
        "skipped_binary": skipped_binary,
        "skipped_test_or_fixture": skipped_test_or_fixture,
        "truncated_files": truncated,
        "paths": sorted(files.keys()),
    }
    return files, meta


def load_detectors(module_id: str) -> tuple[dict[str, Detector], frozenset[str]] | None:
    lib_name = MODULE_DETECTOR_LIBS.get(module_id)
    if not lib_name:
        return None
    try:
        mod = importlib.import_module(lib_name)
    except ImportError:
        return None
    detectors = getattr(mod, "DETECTORS", None)
    if not isinstance(detectors, dict) or not detectors:
        return None
    signal_only = getattr(mod, "SIGNAL_ONLY", frozenset())
    if not isinstance(signal_only, (set, frozenset)):
        signal_only = frozenset()
    return detectors, frozenset(signal_only)


def run_module_inspection_checks(
    *,
    module_id: str,
    module: dict[str, Any],
    files: Files,
) -> dict[str, Any]:
    """Run registered detectors for a module. Index by control_id and check_id."""
    loaded = load_detectors(module_id)
    if loaded is None:
        return {
            "module_id": module_id,
            "available": False,
            "reason": "no_detector_lib",
            "by_control_id": {},
            "by_check_id": {},
            "rows": [],
        }
    detectors, signal_only = loaded
    rows: list[dict[str, Any]] = []
    by_check: dict[str, dict[str, Any]] = {}
    rows_by_control: dict[str, list[dict[str, Any]]] = {}
    skipped_not_executable: list[str] = []
    verdict_counts: dict[str, int] = {}

    for check in module.get("inspection_checks") or []:
        if not isinstance(check, dict):
            continue
        cid = str(check.get("check_id") or "")
        control_id = str(check.get("control_id") or "")
        if not cid or cid not in detectors:
            continue
        if check.get("validation_status") != "executable":
            skipped_not_executable.append(cid)
            continue
        result = detectors[cid](files)
        verdict = str(result.get("verdict") or "requires_review")
        reason = str(result.get("reason") or "")
        row = {
            "check_id": cid,
            "control_id": control_id,
            "verdict": verdict,
            "reason": reason,
            "signal_only": cid in signal_only,
            "automation": check.get("automation") or check.get("automation_level"),
        }
        rows.append(row)
        by_check[cid] = row
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        if control_id:
            rows_by_control.setdefault(control_id, []).append(row)

    by_control: dict[str, dict[str, Any]] = {}
    for control_id, group in rows_by_control.items():
        chosen = min(group, key=lambda r: _VERDICT_RANK.get(str(r["verdict"]), 1))
        if len(group) > 1:
            chosen = {
                **chosen,
                "signal_only": all(r["signal_only"] for r in group),
                "siblings": [
                    {"check_id": r["check_id"], "verdict": r["verdict"]} for r in group
                ],
            }
        by_control[control_id] = chosen

    return {
        "module_id": module_id,
        "available": True,
        "detector_count": len(detectors),
        "ran_count": len(rows),
        "verdict_counts": verdict_counts,
        "skipped_not_executable": skipped_not_executable,
        "by_control_id": by_control,
        "by_check_id": by_check,
        "rows": rows,
        "note": (
            "Inspection detectors enrich drafts only. Verdicts are not product "
            "certificates and do not alone create gaps."
        ),
    }


def _previous_inspection_report(run_dir: Path, module_id: str) -> tuple[Path, dict[str, Any]] | None:
    """Latest sibling run (by report mtime) that has an inspection report for module_id."""
    run_dir = run_dir.expanduser().resolve()
    parent = run_dir.parent
    if not parent.is_dir():
        return None
    name = f"inspection_checks-{module_id}.json"
    candidates: list[tuple[float, Path]] = []
    for sibling in parent.iterdir():
        if not sibling.is_dir() or sibling.resolve() == run_dir:
            continue
        if not sibling.name.startswith("run-"):
            continue
        report = sibling / "code" / "evaluations" / name
        if report.is_file():
            candidates.append((report.stat().st_mtime, report))
    if not candidates:
        return None
    _, path = max(candidates)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return path, data


def compare_with_previous_run(
    run_dir: Path,
    module_id: str,
    report: dict[str, Any],
) -> dict[str, Any]:
    """Verdict drift vs the latest previous run of the same audited repo.

    Drift is an investigation lead for continuous audits — a verdict change is
    not by itself a regression or an improvement of legal compliance.
    """
    previous = _previous_inspection_report(run_dir, module_id)
    if previous is None or not report.get("available"):
        return {"baseline": None, "changed": [], "added": [], "removed": []}
    prev_path, prev = previous
    prev_rows = prev.get("by_check_id") or {}
    cur_rows = report.get("by_check_id") or {}
    changed = [
        {
            "check_id": cid,
            "control_id": row.get("control_id"),
            "from": (prev_rows.get(cid) or {}).get("verdict"),
            "to": row.get("verdict"),
        }
        for cid, row in sorted(cur_rows.items())
        if cid in prev_rows and (prev_rows.get(cid) or {}).get("verdict") != row.get("verdict")
    ]
    return {
        "baseline": prev_path.parent.parent.parent.name,
        "changed": changed,
        "added": sorted(set(cur_rows) - set(prev_rows)),
        "removed": sorted(set(prev_rows) - set(cur_rows)),
    }
