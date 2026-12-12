#!/usr/bin/env python3
"""Deterministic draft findings: tech-scope obligations ← inventory signal categories.

The LLM should enrich functional prose; this script sets a base status from signals
without inventing legal conclusions.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()

# Signal category → obligation keyword hints (matched against obligation id/title/text).
CATEGORY_HINTS: dict[str, tuple[str, ...]] = {
    "pii_field": ("personal", "pii", "datos", "data_minim", "inventory", "registro"),
    "auth": ("access", "auth", "seguridad", "security", "credential", "acceso"),
    "tracking": ("tracking", "analytics", "marketing", "cookie", "consent"),
    "storage": ("storage", "retention", "almacen", "conserv"),
    "transfer": ("transfer", "cross", "internacional", "tercer"),
    "consent": ("consent", "consentimiento", "opt-in", "opt_in"),
    "logging": ("log", "audit", "trazabil", "registro"),
    "crypto": ("encrypt", "cifr", "crypto", "security", "seguridad"),
}

TECH_SCOPES = frozenset({"code", "application", "infrastructure", "tech", "technical"})


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _catalog_jurisdiction_paths() -> dict[str, str]:
    catalog_path = ROOT / "registry" / "catalog.json"
    if not catalog_path.is_file():
        return {}
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    return {
        e["id"]: e["module_path"]
        for e in catalog.get("entries", [])
        if e.get("kind") == "jurisdiction" and e.get("module_path")
    }


def _load_inventory(run_dir: Path, inventory_path: Path | None) -> dict[str, Any]:
    if inventory_path and inventory_path.is_file():
        return json.loads(inventory_path.read_text(encoding="utf-8"))
    candidates = [
        run_dir / "code" / "privacy_inventory.json",
        run_dir / "code" / "privacy-inventory.json",  # hyphenated alias (MCP / older runs)
        run_dir / "code" / "inventory.json",
        run_dir / "code" / "signals.json",
    ]
    for path in candidates:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _normalize_category_entry(value: Any) -> dict[str, Any]:
    """Accept both ``{count, top_paths}`` objects and legacy integer counts."""
    if isinstance(value, dict):
        count = value.get("count")
        if count is None and isinstance(value.get("top_paths"), list):
            count = len(value["top_paths"])
        top_paths = value.get("top_paths") or []
        if not isinstance(top_paths, list):
            top_paths = []
        return {
            "count": int(count or 0),
            "unique_paths": int(value.get("unique_paths") or 0),
            "top_paths": top_paths,
        }
    if isinstance(value, bool):
        return {"count": int(value), "unique_paths": 0, "top_paths": []}
    if isinstance(value, (int, float)):
        return {"count": int(value), "unique_paths": 0, "top_paths": []}
    return {"count": 0, "unique_paths": 0, "top_paths": []}


def _by_category(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = inventory.get("by_category") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): _normalize_category_entry(v) for k, v in raw.items()}


def _categories_present(inventory: dict[str, Any]) -> set[str]:
    by_cat = _by_category(inventory)
    if by_cat:
        return {k for k, v in by_cat.items() if (v.get("count") or 0) > 0}
    cats = {s.get("category") for s in inventory.get("signals") or [] if s.get("category")}
    return {c for c in cats if c}


def _evidence_for_category(inventory: dict[str, Any], category: str, limit: int = 3) -> list[str]:
    by_cat = _by_category(inventory)
    if category in by_cat:
        paths: list[str] = []
        for item in (by_cat[category].get("top_paths") or [])[:limit]:
            if isinstance(item, dict) and item.get("path"):
                paths.append(str(item["path"]))
            elif isinstance(item, str):
                paths.append(item)
        return paths
    refs: list[str] = []
    for sig in inventory.get("signals") or []:
        if sig.get("category") == category:
            refs.append(f"{sig.get('path')}:{sig.get('line')}")
            if len(refs) >= limit:
                break
    return refs


def _obligation_text(obl: dict[str, Any]) -> str:
    parts = [
        obl.get("id") or "",
        obl.get("title") or "",
        obl.get("title_en") or "",
        obl.get("title_es") or "",
        obl.get("summary") or "",
        obl.get("summary_en") or "",
        obl.get("summary_es") or "",
        obl.get("topic") or "",
        " ".join(obl.get("tags") or []),
        " ".join(obl.get("evidence_kinds") or []),
        " ".join(obl.get("control_ids") or []),
        " ".join(obl.get("tech_check_ids") or []),
    ]
    return " ".join(str(p) for p in parts).lower()


def _obligation_in_tech_scope(obl: dict[str, Any], module_tech_scope: bool) -> bool:
    oid = str(obl.get("id") or "")
    if oid.startswith("tech_"):
        return True
    kinds = {str(k).lower() for k in (obl.get("evidence_kinds") or [])}
    if kinds & TECH_SCOPES:
        return True
    scope = obl.get("scope") or obl.get("evaluation_scope") or obl.get("tech_scope")
    if isinstance(scope, list):
        return bool(set(scope) & TECH_SCOPES) or (module_tech_scope and not scope)
    if isinstance(scope, str):
        return scope.lower() in TECH_SCOPES or scope.lower() == "tech_scope"
    if obl.get("tech_scope") is True:
        return True
    return bool(module_tech_scope)


def _match_categories(obl: dict[str, Any], categories: set[str]) -> list[str]:
    text = _obligation_text(obl)
    matched: list[str] = []
    for cat in categories:
        hints = CATEGORY_HINTS.get(cat) or ()
        if any(h in text for h in hints):
            matched.append(cat)
    return matched


def _priority_for(status: str, categories: list[str]) -> str:
    if status == "fail":
        return "P0"
    if status in {"gap", "needs_manual"} and ("auth" in categories or "pii_field" in categories):
        return "P1"
    if "auth" in categories or "pii_field" in categories:
        return "P1"
    return "P2"


def evaluate_run(
    run_dir: Path,
    *,
    inventory_path: Path | None = None,
    merge: bool = True,
) -> dict[str, Any]:
    run_dir = Path(run_dir)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    inventory = _load_inventory(run_dir, inventory_path)
    categories = _categories_present(inventory)
    j_paths = _catalog_jurisdiction_paths()
    drafts: list[dict[str, Any]] = []

    for mid in manifest.get("modules") or []:
        rel = j_paths.get(mid)
        if not rel:
            continue
        mod_path = ROOT / rel
        if not mod_path.is_file():
            continue
        mod = json.loads(mod_path.read_text(encoding="utf-8"))
        module_tech = bool(mod.get("tech_scope"))
        obligations = mod.get("obligations") or []
        for obl in obligations:
            if not _obligation_in_tech_scope(obl, module_tech):
                continue
            oid = obl.get("id") or ""
            if not oid:
                continue
            matched = _match_categories(obl, categories)
            tech_check_ids = list(obl.get("tech_check_ids") or [])
            control_ids = list(obl.get("control_ids") or [])
            title = (
                obl.get("title_en")
                or obl.get("title_es")
                or obl.get("title")
                or obl.get("topic")
                or oid
            )
            if matched:
                evid = []
                for cat in matched:
                    evid.extend(_evidence_for_category(inventory, cat))
                # Signal leads are investigation drafts — never inflate product gap/fail counts.
                status = "needs_manual"
                priority = _priority_for(status, matched)
                functional = {
                    "implication": (
                        f"Code signals suggest activity related to: {', '.join(matched)}. "
                        "Confirm whether personal data is actually processed and controlled."
                    ),
                    "why_it_matters": (
                        "Unreviewed signal categories can hide retention, access, or transfer risks for users."
                    ),
                    "risk": "Residual uncertainty until evidence of the control is confirmed.",
                    "decision": (
                        "Analyst/LLM must re-qualify to pass, gap, or fail after reviewing paths "
                        "and platform evidence — do not treat this draft as a product gap."
                    ),
                }
                summary = (
                    f"Inventory signals ({', '.join(matched)}) map to obligation `{oid}` — "
                    "needs_manual review (not a product gap yet)."
                )
            else:
                # No automatic match: skip entirely (do not write a fake gap).
                continue
            finding = {
                "id": f"finding-auto-{mid}-{oid}".replace("/", "-")[:120],
                "status": status,
                "priority": priority,
                "title": title[:200],
                "summary": summary,
                "functional": functional,
                "technical": {
                    "obligation_ids": [oid],
                    "tech_check_ids": tech_check_ids,
                    "control_ids": control_ids,
                    "evidence_refs": evid[:6],
                    "remediation": "Confirm control evidence in code/platforms; update status after review.",
                },
                "risk": functional["risk"],
                "jurisdiction_ids": [mid],
                "obligation_ids": [oid],
                "tech_check_ids": tech_check_ids,
                "control_ids": control_ids,
                "evidence_refs": evid[:6],
                "evidence_status": "signal_found",
                "source": "evaluate_obligations",
                "draft_kind": "signal_lead",
            }
            drafts.append(finding)

    findings_dir = run_dir / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)
    index_path = findings_dir / "index.json"
    existing: list[dict] = []
    if merge and index_path.is_file():
        existing = json.loads(index_path.read_text(encoding="utf-8")).get("items") or []
    # Prefer human/LLM findings; append auto drafts that do not collide on id.
    existing_ids = {f.get("id") for f in existing}
    existing_obl = set()
    for f in existing:
        existing_obl |= set(f.get("obligation_ids") or [])
    merged = list(existing)
    added = 0
    for d in drafts:
        if d["id"] in existing_ids:
            continue
        if set(d.get("obligation_ids") or []) & existing_obl:
            continue
        merged.append(d)
        added += 1
        _write_json(findings_dir / f"{d['id']}.json", d)
    _write_json(index_path, {"items": merged})
    summary = {
        "run_id": manifest.get("run_id"),
        "categories_present": sorted(categories),
        "drafts_proposed": len(drafts),
        "drafts_added": added,
        "findings_total": len(merged),
    }
    _write_json(run_dir / "code" / "evaluations" / "evaluate_obligations.json", summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Draft findings from inventory signals")
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--inventory", default=None, help="Path to privacy_inventory.json")
    parser.add_argument(
        "--root",
        default=None,
        help="If set and no inventory file exists, run privacy_inventory.py into code/",
    )
    parser.add_argument("--no-merge", action="store_true", help="Replace findings index with drafts only")
    args = parser.parse_args()
    run_dir = Path(args.run_dir)
    inv_path = Path(args.inventory) if args.inventory else None

    if args.root and (inv_path is None or not inv_path.is_file()):
        inv_out = run_dir / "code" / "privacy_inventory.json"
        inv_script = (
            ROOT / "skills" / "global-privacy-compliance-auditor" / "scripts" / "privacy_inventory.py"
        )
        if not inv_script.is_file():
            # skill/engine layout
            alt = ROOT / "scripts" / "privacy_inventory.py"
            inv_script = alt if alt.is_file() else inv_script
        if inv_script.is_file():
            import subprocess

            subprocess.run(
                [sys.executable, str(inv_script), "--root", args.root, "--output", str(inv_out)],
                check=False,
            )
            inv_path = inv_out

    summary = evaluate_run(run_dir, inventory_path=inv_path, merge=not args.no_merge)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
