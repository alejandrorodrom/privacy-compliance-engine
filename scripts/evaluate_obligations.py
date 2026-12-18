#!/usr/bin/env python3
"""Deterministic draft findings: tech-scope obligations ← inventory + platforms + intake.

Walks every tech-scope obligation (one draft each). Reclassifies to pass/gap/
not_applicable only under strong deterministic rules; otherwise needs_manual.
The LLM enriches functional prose per finding afterward — does not invent the draft set.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from engine_paths import resolve_engine_root  # noqa: E402
from inspection_runtime import (  # noqa: E402
    compare_with_previous_run,
    load_files_for_inspection,
    resolve_code_root,
    run_module_inspection_checks,
)

ROOT = resolve_engine_root()

# Signal category → obligation keyword hints (matched against obligation id/title/text).
CATEGORY_HINTS: dict[str, tuple[str, ...]] = {
    "pii_field": ("personal", "pii", "datos", "data_minim", "inventory", "registro"),
    "auth": ("access", "auth", "seguridad", "security", "credential", "acceso", "iam"),
    "tracking": ("tracking", "analytics", "marketing", "cookie", "consent"),
    "storage": ("storage", "retention", "almacen", "conserv", "purge", "ttl"),
    "transfer": ("transfer", "cross", "internacional", "tercer", "processor", "outsourced"),
    "consent": ("consent", "consentimiento", "opt-in", "opt_in", "withdraw", "revoke"),
    "logging": ("log", "audit", "trazabil", "registro"),
    "crypto": ("encrypt", "cifr", "crypto", "security", "seguridad", "transit", "rest"),
    "special_category": (
        "special_categ",
        "categorías especiales",
        "sensitive",
        "sensib",
        "sensív",
        "health",
        "salud",
        "saúde",
        "biometr",
        "genetic",
        "genétic",
    ),
    "automated_decision": ("automated", "automatiz", "profiling", "perfilad", "perfilamiento", "scoring"),
    "minor_age": ("children", "child", "minor", "menor", "niñ", "nna", "kids", "parental", "adolescent", "crianç"),
    "privacy_notice": (
        "transparen",
        "privacy notice",
        "privacy polic",
        "aviso de privacidad",
        "política de privacidad",
        "política de privacidade",
        "art. 13",
        "art. 14",
    ),
    "incident": ("incident", "breach", "brecha", "violación de seguridad", "violação", "33(5)"),
}

TECH_SCOPES = frozenset({"code", "application", "infrastructure", "tech", "technical"})

# Prefer product code / contracts over SQL dumps in evidence_refs.
_EVIDENCE_PATH_RANK: list[tuple[str, int]] = [
    (r"\.(go|ts|tsx|js|jsx|py|java|rb|php|rs)$", 0),
    (r"openapi|swagger|\.ya?ml$|\.json$", 1),
    (r"\.(tf|toml|md)$", 2),
    (r"\.sql$", 4),
]

_CONTROL_PATH_HINTS = re.compile(
    r"(?i)(retention|purge|ttl|expire|erase|delet(?:e|ion)|anonymiz|dsar|"
    r"export|portab|rectif|opt[_-]?out|consent|withdraw|revok|"
    r"(?<![a-z])arco|oposici|cancelaci|bloqueo|supresi|revoca|depura|aviso[_-]?de[_-]?privacidad)"
)

# Path/identifier hints that a rights or retention control exists (es + en).
# A hint only prevents a deterministic gap; it never yields pass.
_RIGHTS_PATH_HINTS = re.compile(
    r"(?i)(erase|delet(?:e|ion)|export|dsar|portab|rectif|rights|opt[_-]?out|"
    r"restrict(?:ion|ed[_-]?processing)|objection|limitaci|"
    r"(?<![a-z])arco|derechos|oposici|cancelaci|bloqueo|supresi|revoca|darse[_-]?de[_-]?baja)"
)
_RETENTION_PATH_HINTS = re.compile(
    r"(?i)(retention|purge|ttl|expire|anonymiz|depura|supresi|conservaci|caducidad)"
)

_RIGHTS_ID = re.compile(r"(?i)(tech_rights_|tech_portability|tech_storage_limitation|rights_)")
_RETENTION_ID = re.compile(r"(?i)(retention|purge|storage_limitation)")
_CONSENT_ID = re.compile(r"(?i)(consent)")
_PROCESSOR_ID = re.compile(r"(?i)(processor|outsourced|cross_border|transfer)")
_ENCRYPT_ID = re.compile(r"(?i)(encrypt|crypto|transit|rest|db_storage|hardening|backup|iam_auth)")
# Brazil-only intake key for NNA / ECA Digital applicability (zero effect on other modules).
_BR_MINORS_ID = re.compile(r"(?i)^tech_(?:children_adolescents|eca_)")
_BR_MINORS_INTAKE_KEY = "children_digital_access"

# Obligation keyword → platform check_id substrings for infra pass linkage.
_PLATFORM_CHECK_HINTS: dict[str, tuple[str, ...]] = {
    "encrypt": ("encrypt", "tls", "ssl", "crypto", "https"),
    "transit": ("encrypt", "tls", "ssl", "https", "network"),
    "rest": ("encrypt", "at-rest", "at_rest", "storage", "managed"),
    "backup": ("backup", "retention", "snapshot"),
    "iam": ("access", "iam", "auth", "rbac", "identity"),
    "db_storage": ("data-surface", "data_surface", "database", "managed", "storage", "encrypt"),
    "hardening": ("hardening", "firewall", "network", "exposure", "encrypt"),
    "network": ("network", "exposure", "firewall", "tls"),
}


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
        run_dir / "code" / "privacy-inventory.json",  # Hyphenated alias (MCP / older runs).
        run_dir / "code" / "inventory.json",
        run_dir / "code" / "signals.json",
    ]
    for path in candidates:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _load_intake(run_dir: Path) -> dict[str, Any]:
    for rel in ("intake/answers.json", "intake.json", "intake/intake.json"):
        path = run_dir / rel
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return {}
            if isinstance(data, dict):
                # Intake JSON may nest answers; flatten before key lookups.
                if isinstance(data.get("answers"), dict):
                    flat = dict(data)
                    flat.update(data["answers"])
                    return flat
                return data
    return {}


def _parse_iso_date(value: str | None) -> date | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()[:10]
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _regime_preference(intake: dict[str, Any]) -> str | None:
    """Map intake law_regime_timing → ley_19628 | ley_21719 | both | None."""
    raw = intake.get("law_regime_timing")
    if raw is None:
        raw = intake.get("law_regime_timing_answer")
    if isinstance(raw, dict):
        raw = raw.get("answer") or raw.get("value") or raw.get("text")
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if not text or text in {"unknown", "n/a", "na", "?"}:
        return None
    if "both" in text or "ambas" in text or "dual" in text:
        return "both"
    if "21.719" in text or "21719" in text or "reform" in text or "diferid" in text or "2027" in text:
        return "ley_21719"
    if "19.628" in text or "19628" in text or "vigente" in text or "current" in text or "actual" in text:
        return "ley_19628"
    return None


def _obligation_active_for_date(
    obl: dict[str, Any],
    *,
    as_of: date,
    regime_pref: str | None,
) -> bool:
    """Honor optional regime / applies_from / applies_until dual-track fields."""
    regime = obl.get("regime")
    if isinstance(regime, str) and regime_pref and regime_pref != "both":
        if regime not in {regime_pref, "both"}:
            return False

    applies_from = _parse_iso_date(obl.get("applies_from") if isinstance(obl.get("applies_from"), str) else None)
    applies_until = _parse_iso_date(obl.get("applies_until") if isinstance(obl.get("applies_until"), str) else None)

    # Explicit intake preference overrides pure date windows for the chosen regime.
    if regime_pref in {"ley_19628", "ley_21719"} and isinstance(regime, str):
        return regime in {regime_pref, "both"}

    if applies_from and as_of < applies_from:
        return False
    if applies_until and as_of > applies_until:
        return False
    return True


def _load_platform_statuses(run_dir: Path) -> dict[str, str]:
    """Merge check_id → status from platforms/*/access.json and checks/*.json."""
    statuses: dict[str, str] = {}
    platforms = run_dir / "platforms"
    if not platforms.is_dir():
        return statuses
    for plat_dir in sorted(platforms.iterdir()):
        if not plat_dir.is_dir():
            continue
        access = plat_dir / "access.json"
        if access.is_file():
            try:
                data = json.loads(access.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data = {}
            raw = data.get("statuses") or {}
            if isinstance(raw, dict):
                for cid, st in raw.items():
                    if cid and st:
                        statuses[str(cid)] = str(st)
        checks_dir = plat_dir / "checks"
        if checks_dir.is_dir():
            for check_file in checks_dir.glob("*.json"):
                try:
                    cdata = json.loads(check_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    continue
                cid = cdata.get("check_id") or check_file.stem
                st = cdata.get("status")
                if cid and st:
                    statuses[str(cid)] = str(st)
    return statuses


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


def _path_rank(path: str) -> int:
    lower = path.lower()
    for pattern, rank in _EVIDENCE_PATH_RANK:
        if re.search(pattern, lower):
            return rank
    return 3


def _evidence_for_category(inventory: dict[str, Any], category: str, limit: int = 3) -> list[str]:
    by_cat = _by_category(inventory)
    paths: list[str] = []
    if category in by_cat:
        for item in by_cat[category].get("top_paths") or []:
            if isinstance(item, dict) and item.get("path"):
                paths.append(str(item["path"]))
            elif isinstance(item, str):
                paths.append(item)
    else:
        for sig in inventory.get("signals") or []:
            if sig.get("category") == category and sig.get("path"):
                line = sig.get("line")
                paths.append(f"{sig.get('path')}:{line}" if line is not None else str(sig.get("path")))
    paths.sort(key=_path_rank)
    return paths[:limit]


def _all_inventory_paths(inventory: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for cat, entry in _by_category(inventory).items():
        for item in entry.get("top_paths") or []:
            if isinstance(item, dict) and item.get("path"):
                paths.append(str(item["path"]))
            elif isinstance(item, str):
                paths.append(item)
    for sig in inventory.get("signals") or []:
        if sig.get("path"):
            paths.append(str(sig["path"]))
    return paths


def _control_hint_paths(inventory: dict[str, Any], limit: int = 6) -> list[str]:
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    for path in _all_inventory_paths(inventory):
        if path in seen:
            continue
        seen.add(path)
        if _CONTROL_PATH_HINTS.search(path):
            ranked.append((_path_rank(path), path))
    ranked.sort()
    return [p for _, p in ranked[:limit]]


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
        obl.get("citation") or "",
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


def _control_ids_for(mod: dict[str, Any], oid: str, obl: dict[str, Any]) -> list[str]:
    ids = list(obl.get("control_ids") or [])
    for mapping in mod.get("control_mappings") or []:
        if mapping.get("obligation_id") == oid:
            for cid in mapping.get("control_ids") or []:
                if cid not in ids:
                    ids.append(cid)
    return ids


def _tech_check_ids_for(obl: dict[str, Any]) -> list[str]:
    return list(obl.get("tech_check_ids") or [])


def _obligation_title(obl: dict[str, Any], oid: str) -> str:
    title = (
        obl.get("title_es")
        or obl.get("title_en")
        or obl.get("title")
        or obl.get("summary_es")
        or obl.get("summary_en")
        or obl.get("summary")
        or oid
    )
    # Never fall back to a bare topic label as the finding title.
    if title == obl.get("topic"):
        title = obl.get("summary") or oid
    return str(title)[:200]


def _intake_truthy(intake: dict[str, Any], key: str) -> bool | None:
    """Return True/False when intake answers clearly; None if unknown/absent."""
    if key not in intake and key + "_answer" not in intake:
        # Nested list form: ``[{id, answer}, ...]``.
        items = intake.get("items") or intake.get("prompts") or []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("id") == key:
                    return _coerce_truthy(item.get("answer") if "answer" in item else item.get("value"))
        return None
    raw = intake.get(key)
    if raw is None:
        raw = intake.get(key + "_answer")
    return _coerce_truthy(raw)


def _coerce_truthy(raw: Any) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    if isinstance(raw, dict):
        if "value" in raw:
            return _coerce_truthy(raw.get("value"))
        if "answer" in raw:
            return _coerce_truthy(raw.get("answer"))
        return None
    if isinstance(raw, list):
        if not raw:
            return False
        return True
    text = str(raw).strip().lower()
    if text in {"", "unknown", "n/a", "na", "none", "null", "unsure", "?"}:
        return None
    if text in {"no", "false", "n", "0", "absent", "none_present", "not_present"}:
        return False
    if text in {"yes", "true", "y", "1", "present", "si", "sí"}:
        return True
    if any(w in text for w in ("none", "no hay", "not present", "absent", "sin ")):
        return False
    return True


def _has_product_pii(categories: set[str]) -> bool:
    return "pii_field" in categories or "storage" in categories


def _paths_suggest_control(inventory: dict[str, Any], patterns: re.Pattern[str]) -> bool:
    for path in _all_inventory_paths(inventory):
        if patterns.search(path):
            return True
    for sig in inventory.get("signals") or []:
        ident = str(sig.get("identifier") or "")
        if patterns.search(ident):
            return True
    return False


def _linked_platform_checks(oid: str, tech_check_ids: list[str], platform_statuses: dict[str, str]) -> dict[str, str]:
    """Return subset of platform statuses linked to this obligation."""
    linked: dict[str, str] = {}
    for cid in tech_check_ids:
        if cid in platform_statuses:
            linked[cid] = platform_statuses[cid]
    oid_l = oid.lower()
    text_hints: list[str] = []
    for key, hints in _PLATFORM_CHECK_HINTS.items():
        if key in oid_l:
            text_hints.extend(hints)
    if _ENCRYPT_ID.search(oid):
        text_hints.extend(_PLATFORM_CHECK_HINTS["encrypt"])
        text_hints.extend(_PLATFORM_CHECK_HINTS["transit"])
        text_hints.extend(_PLATFORM_CHECK_HINTS["rest"])
    if not text_hints and not linked:
        return linked
    for cid, st in platform_statuses.items():
        cid_l = cid.lower()
        if any(h in cid_l for h in text_hints):
            linked[cid] = st
    return linked


def _classify_obligation(
    *,
    module_id: str = "",
    oid: str,
    obl: dict[str, Any],
    matched: list[str],
    categories: set[str],
    inventory: dict[str, Any],
    intake: dict[str, Any],
    platform_statuses: dict[str, str],
    tech_check_ids: list[str],
) -> tuple[str, str, str, list[str]]:
    """Return (status, draft_kind, evidence_status, rule_notes_as_refs_extra).

    Weak absence never becomes gap. Strong rules only.
    """
    notes: list[str] = []
    linked = _linked_platform_checks(oid, tech_check_ids, platform_statuses)

    # All linked collector checks are stack N/A → obligation not applicable.
    if linked and all(st == "not_applicable" for st in linked.values()):
        notes.extend(f"platform:{cid}={st}" for cid, st in sorted(linked.items())[:4])
        return "not_applicable", "stack_na", "platform_na", notes

    # Positive infra evidence can yield pass; collector fail never auto-fails here.
    if linked:
        statuses = set(linked.values())
        if statuses <= {"pass", "not_applicable"} and "pass" in statuses:
            notes.extend(f"platform:{cid}={st}" for cid, st in sorted(linked.items())[:4])
            return "pass", "control_observed", "platform_pass", notes
        if "fail" in statuses:
            notes.extend(f"platform:{cid}={st}" for cid, st in sorted(linked.items())[:4])
            kind = "signal_lead" if matched else "module_coverage"
            return "needs_manual", kind, "platform_fail_review", notes

    # Brazil NNA / ECA Digital controls: scoped strictly to br-lgpd so other
    # modules are completely unaffected.
    if module_id == "br-lgpd" and _BR_MINORS_ID.search(oid):
        minors_answer = _intake_truthy(intake, _BR_MINORS_INTAKE_KEY)
        if minors_answer is False:
            notes.append("rule:minors_intake_no")
            return "not_applicable", "stack_na", "intake_na", notes
        if minors_answer is True:
            notes.append("rule:minors_intake_yes")
            return "needs_manual", "signal_lead", "intake_applicable", notes

    has_pii = _has_product_pii(categories)
    retention_answer = _intake_truthy(intake, "retention_jobs")
    rights_answer = _intake_truthy(intake, "rights_tech_channel")
    conditional_unresolved = (
        module_id == "br-lgpd"
        and (obl.get("runtime_applicability") or {}).get("default_state") == "requires_review"
    )
    marketing_answer = _intake_truthy(intake, "marketing_channels")
    has_tracking_code = "tracking" in categories
    has_consent_signals = "consent" in categories
    has_transfer = "transfer" in categories

    # Retention gap only under strong preconditions (PII + explicit "no" jobs + no hint).
    # unknown / absent intake → needs_manual (missing evidence ≠ product gap).
    if _RETENTION_ID.search(oid):
        purge_hint = _paths_suggest_control(inventory, _RETENTION_PATH_HINTS)
        if has_pii and retention_answer is False and not purge_hint:
            notes.append("rule:retention_missing_with_pii")
            return "gap", "control_missing", "rule_retention", notes
        if has_pii and retention_answer is None and not purge_hint:
            kind = "signal_lead" if matched else "module_coverage"
            notes.append("rule:retention_intake_unknown")
            return "needs_manual", kind, "intake_unknown", notes

    # Rights gap only when PII is present, channel absent, and no code hints.
    if _RIGHTS_ID.search(oid):
        rights_hint = _paths_suggest_control(inventory, _RIGHTS_PATH_HINTS)
        if has_pii and rights_answer is False and not rights_hint:
            # Conditional rights (e.g. portability pending regulation) need
            # their own applicability first; a missing generic channel is not enough.
            if conditional_unresolved:
                kind = "signal_lead" if matched else "module_coverage"
                notes.append("rule:rights_conditional_no_auto_gap")
                return "needs_manual", kind, "conditional_review", notes
            notes.append("rule:rights_channel_absent_with_pii")
            return "gap", "control_missing", "rule_rights", notes
        if has_pii and rights_answer is True and not rights_hint:
            kind = "signal_lead" if matched else "module_coverage"
            notes.append("rule:rights_claimed_but_no_code_hint")
            return "needs_manual", kind, "intake_vs_code", notes

    # Consent gap only with inventory tracking signals and zero consent signals.
    if _CONSENT_ID.search(oid):
        if has_tracking_code and not has_consent_signals:
            notes.append("rule:tracking_without_consent_signals")
            return "gap", "control_missing", "rule_consent", notes
        if marketing_answer is True and not has_tracking_code and not has_consent_signals:
            kind = "signal_lead" if matched else "module_coverage"
            notes.append("rule:marketing_intake_without_tracking_code")
            return "needs_manual", kind, "intake_vs_code", notes
        if marketing_answer is False and not has_tracking_code:
            # Do not force N/A: consent may still apply for lawful basis elsewhere.
            notes.append("rule:no_marketing_stack")

    # Processor / cross-border: needs_manual when transfer/cloud; else module_coverage.
    if _PROCESSOR_ID.search(oid):
        if has_transfer or platform_statuses:
            kind = "signal_lead" if matched else "module_coverage"
            notes.append("rule:egress_or_platforms_present")
            return "needs_manual", kind, "egress_review", notes

    if matched:
        return "needs_manual", "signal_lead", "signal_found", notes
    return "needs_manual", "module_coverage", "no_signal", notes


def _priority_for(status: str, draft_kind: str, categories: list[str] | set[str]) -> str:
    cats = set(categories)
    if status == "fail":
        return "P0"
    if status == "gap" and ("auth" in cats or "pii_field" in cats or "storage" in cats):
        return "P1"
    if status == "gap":
        return "P1"
    sensitive = "auth" in cats or "pii_field" in cats or "special_category" in cats
    if status == "needs_manual" and sensitive:
        return "P1"
    if draft_kind == "module_coverage" and not sensitive:
        return "P2"
    if sensitive:
        return "P1"
    return "P2"


def _functional_for(
    *,
    oid: str,
    obl: dict[str, Any],
    status: str,
    draft_kind: str,
    matched: list[str],
) -> dict[str, str]:
    summary = str(obl.get("summary") or obl.get("summary_en") or obl.get("summary_es") or oid)
    citation = str(obl.get("citation") or "")
    cite = f" ({citation})" if citation else ""
    if status == "pass":
        return {
            "implication": (
                f"Platform/collector evidence supports the technical control for `{oid}`{cite}: {summary}"
            ),
            "why_it_matters": "Observed controls reduce exposure risk for personal data in transit/rest or related infra.",
            "risk": "Residual risk depends on scope coverage of the linked checks.",
            "decision": "Keep as pass unless a deeper review contradicts the collector evidence.",
        }
    if status == "gap":
        return {
            "implication": (
                f"Strong negative pattern for `{oid}`{cite}: {summary} "
                "No adequate technical control evidence was found under deterministic rules."
            ),
            "why_it_matters": (
                "Missing technical controls for this obligation can leave data subjects without "
                "operable protection (retention, rights, or consent) in the product stack."
            ),
            "risk": "Elevated residual risk until a control is implemented or evidenced.",
            "decision": "Treat as product gap; implement or evidence the control, then re-run evaluation.",
        }
    if status == "not_applicable":
        return {
            "implication": f"`{oid}`{cite} does not apply to the observed stack: {summary}",
            "why_it_matters": "Avoids false product gaps for controls that do not fit this deployment.",
            "risk": "None for this control on the current stack; re-check if architecture changes.",
            "decision": "Leave as not_applicable unless the stack changes.",
        }
    if draft_kind == "module_coverage":
        return {
            "implication": (
                f"Tech-scope obligation `{oid}`{cite} has no matching inventory signal yet: {summary} "
                "Confirm whether the control exists in code/platforms."
            ),
            "why_it_matters": (
                "Auditors walk the full tech checklist; silence in inventory is not proof of compliance "
                "nor automatic non-compliance."
            ),
            "risk": "Unknown until control presence is confirmed or ruled out.",
            "decision": (
                "Analyst/LLM should re-qualify to pass, gap, or not_applicable after reviewing "
                "paths and platform evidence — do not treat this draft as a product gap yet."
            ),
        }
    matched_txt = ", ".join(matched) if matched else "related signals"
    return {
        "implication": (
            f"Inventory signals ({matched_txt}) relate to `{oid}`{cite}: {summary} "
            "Confirm whether personal data is processed and this control is in place."
        ),
        "why_it_matters": (
            "Unreviewed signal categories can hide retention, access, consent, or transfer risks for users."
        ),
        "risk": "Residual uncertainty until evidence of the control is confirmed.",
        "decision": (
            "Analyst/LLM must re-qualify to pass, gap, or fail after reviewing paths "
            "and platform evidence — do not treat this draft as a product gap."
        ),
    }


def _status_summary(oid: str, status: str, draft_kind: str, matched: list[str]) -> str:
    if status == "pass":
        return f"Obligation `{oid}` — control observed via platform/collector evidence (pass)."
    if status == "gap":
        return f"Obligation `{oid}` — deterministic control_missing (product gap)."
    if status == "not_applicable":
        return f"Obligation `{oid}` — not applicable to observed stack."
    if draft_kind == "module_coverage":
        return (
            f"Obligation `{oid}` — module_coverage draft (no inventory signal); "
            "needs_manual review (not a product gap yet)."
        )
    return (
        f"Inventory signals ({', '.join(matched)}) map to obligation `{oid}` — "
        "needs_manual review (not a product gap yet)."
    )


def _attach_inspection_note(
    notes: list[str],
    inspection_row: dict[str, Any] | None,
) -> None:
    if not inspection_row:
        return
    rows = inspection_row.get("siblings") or [inspection_row]
    for row in rows:
        cid = row.get("check_id") or "?"
        verdict = row.get("verdict") or "?"
        notes.append(f"inspection:{cid}={verdict}")


def evaluate_run(
    run_dir: Path,
    *,
    inventory_path: Path | None = None,
    merge: bool = True,
    as_of: date | None = None,
    code_root: Path | None = None,
) -> dict[str, Any]:
    run_dir = Path(run_dir)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    inventory = _load_inventory(run_dir, inventory_path)
    categories = _categories_present(inventory)
    intake = _load_intake(run_dir)
    platform_statuses = _load_platform_statuses(run_dir)
    j_paths = _catalog_jurisdiction_paths()
    drafts: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    as_of_date = as_of or date.today()
    regime_pref = _regime_preference(intake)
    root = resolve_code_root(run_dir, code_root)
    inspection_files: dict[str, str] = {}
    inspection_file_meta: dict[str, Any] = {}
    if root is not None:
        inspection_files, inspection_file_meta = load_files_for_inspection(root, inventory)
    inspection_by_module: dict[str, dict[str, Any]] = {}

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
        inspection_report: dict[str, Any] | None = None
        if root is not None:
            inspection_report = run_module_inspection_checks(
                module_id=str(mid),
                module=mod,
                files=inspection_files,
            )
            inspection_report["drift"] = compare_with_previous_run(
                run_dir, str(mid), inspection_report
            )
            inspection_by_module[str(mid)] = inspection_report
            paths = list(inspection_file_meta.get("paths") or [])
            file_meta = {
                **{k: v for k, v in inspection_file_meta.items() if k != "paths"},
                "paths": paths[:40],
                "paths_truncated": max(0, len(paths) - 40),
            }
            _write_json(
                run_dir / "code" / "evaluations" / f"inspection_checks-{mid}.json",
                {
                    **inspection_report,
                    "code_root": str(root),
                    "file_meta": file_meta,
                },
            )
        inspection_by_control = (
            (inspection_report or {}).get("by_control_id") or {}
            if inspection_report and inspection_report.get("available")
            else {}
        )

        for obl in obligations:
            if not _obligation_in_tech_scope(obl, module_tech):
                continue
            if not _obligation_active_for_date(obl, as_of=as_of_date, regime_pref=regime_pref):
                continue
            oid = obl.get("id") or ""
            if not oid:
                continue
            matched = _match_categories(obl, categories)
            tech_check_ids = _tech_check_ids_for(obl)
            control_ids = _control_ids_for(mod, str(oid), obl)
            title = _obligation_title(obl, str(oid))

            status, draft_kind, evidence_status, notes = _classify_obligation(
                module_id=str(mid),
                oid=str(oid),
                obl=obl,
                matched=matched,
                categories=categories,
                inventory=inventory,
                intake=intake,
                platform_statuses=platform_statuses,
                tech_check_ids=tech_check_ids,
            )

            inspection_row = inspection_by_control.get(str(oid))
            _attach_inspection_note(notes, inspection_row)
            # Detectors enrich evidence only — never promote to product gap/pass alone.
            # Keyword N/A markers cannot override inventory signals for this obligation.
            if (
                inspection_row
                and status == "needs_manual"
                and inspection_row.get("verdict") == "not_applicable"
                and not inspection_row.get("signal_only")
                and not matched
            ):
                # Domain/track inactive marker from executable check → stack N/A draft.
                status = "not_applicable"
                draft_kind = "stack_na"
                evidence_status = "inspection_na"
                notes.append("rule:inspection_not_applicable")

            evid: list[str] = []
            for cat in matched:
                evid.extend(_evidence_for_category(inventory, cat))
            # Prefer control-hint paths when module_coverage / rights / retention.
            if draft_kind in {"module_coverage", "control_missing"} or not evid:
                for p in _control_hint_paths(inventory):
                    if p not in evid:
                        evid.append(p)
            for note in notes:
                if note.startswith("platform:") and note not in evid:
                    evid.append(note)
            if inspection_row and inspection_row.get("check_id"):
                tag = f"inspection:{inspection_row['check_id']}"
                if tag not in evid:
                    evid.append(tag)
            evid = sorted(set(evid), key=_path_rank)[:6]

            functional = _functional_for(
                oid=str(oid),
                obl=obl,
                status=status,
                draft_kind=draft_kind,
                matched=matched,
            )
            priority = _priority_for(status, draft_kind, matched or categories)
            summary = _status_summary(str(oid), status, draft_kind, matched)

            technical: dict[str, Any] = {
                "obligation_ids": [oid],
                "tech_check_ids": tech_check_ids,
                "control_ids": control_ids,
                "evidence_refs": evid,
                "citation": obl.get("citation") or "",
                "remediation": (
                    "Implement or evidence the control in code/platforms; update status after review."
                    if status == "gap"
                    else "Confirm control evidence in code/platforms; update status after review."
                ),
                "rule_notes": notes,
            }
            if inspection_row:
                technical["inspection_check"] = {
                    "check_id": inspection_row.get("check_id"),
                    "verdict": inspection_row.get("verdict"),
                    "reason": inspection_row.get("reason"),
                    "signal_only": bool(inspection_row.get("signal_only")),
                }
                if inspection_row.get("siblings"):
                    technical["inspection_check"]["siblings"] = inspection_row["siblings"]

            finding = {
                "id": f"finding-auto-{mid}-{oid}".replace("/", "-")[:120],
                "status": status,
                "priority": priority,
                "title": title,
                "summary": summary,
                "functional": functional,
                "technical": technical,
                "risk": functional["risk"],
                "jurisdiction_ids": [mid],
                "obligation_ids": [oid],
                "tech_check_ids": tech_check_ids,
                "control_ids": control_ids,
                "evidence_refs": evid,
                "evidence_status": evidence_status,
                "source": "evaluate_obligations",
                "draft_kind": draft_kind,
            }
            drafts.append(finding)
            status_counts[status] = status_counts.get(status, 0) + 1
            kind_counts[draft_kind] = kind_counts.get(draft_kind, 0) + 1

    findings_dir = run_dir / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)
    index_path = findings_dir / "index.json"
    if merge:
        existing: list[dict] = []
        if index_path.is_file():
            existing = json.loads(index_path.read_text(encoding="utf-8")).get("items") or []
        # Prefer human/LLM findings; append auto drafts that do not collide on id.
        existing_ids = {f.get("id") for f in existing}
        existing_obl: set[Any] = set()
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
    else:
        merged = list(drafts)
        added = len(drafts)
        for old in findings_dir.glob("finding-auto-*.json"):
            old.unlink(missing_ok=True)
        for d in drafts:
            _write_json(findings_dir / f"{d['id']}.json", d)
    _write_json(index_path, {"items": merged})
    inspection_modules_ran = sorted(
        mid for mid, rep in inspection_by_module.items() if rep.get("available")
    )
    summary = {
        "run_id": manifest.get("run_id"),
        "categories_present": sorted(categories),
        "drafts_proposed": len(drafts),
        "drafts_added": added,
        "findings_total": len(merged),
        "status_counts": status_counts,
        "draft_kind_counts": kind_counts,
        "platform_checks_seen": len(platform_statuses),
        "as_of": as_of_date.isoformat(),
        "regime_preference": regime_pref,
        "inspection_runtime": {
            "code_root": str(root) if root else None,
            "modules_ran": inspection_modules_ran,
            "file_count": inspection_file_meta.get("file_count", 0),
            "modules": {
                mid: {
                    "ran_count": rep.get("ran_count", 0),
                    "verdict_counts": rep.get("verdict_counts") or {},
                    "drift_baseline": (rep.get("drift") or {}).get("baseline"),
                    "drift_changed": len((rep.get("drift") or {}).get("changed") or []),
                }
                for mid, rep in sorted(inspection_by_module.items())
                if rep.get("available")
            },
        },
    }
    _write_json(run_dir / "code" / "evaluations" / "evaluate_obligations.json", summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Draft findings from inventory signals + module coverage")
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--inventory", default=None, help="Path to privacy_inventory.json")
    parser.add_argument(
        "--root",
        default=None,
        help="If set and no inventory file exists, run privacy_inventory.py into code/",
    )
    parser.add_argument("--no-merge", action="store_true", help="Replace findings index with drafts only")
    parser.add_argument(
        "--as-of",
        default=None,
        help="ISO date (YYYY-MM-DD) for dual-track applies_from/applies_until filtering (default: today)",
    )
    args = parser.parse_args()
    run_dir = Path(args.run_dir)
    inv_path = Path(args.inventory) if args.inventory else None
    as_of_date = _parse_iso_date(args.as_of) if args.as_of else None

    if args.root and (inv_path is None or not inv_path.is_file()):
        inv_out = run_dir / "code" / "privacy_inventory.json"
        inv_script = (
            ROOT / "skills" / "global-privacy-compliance-auditor" / "scripts" / "privacy_inventory.py"
        )
        if not inv_script.is_file():
            # Fallback when the skill is unpacked without a nested engine/.
            alt = ROOT / "scripts" / "privacy_inventory.py"
            inv_script = alt if alt.is_file() else inv_script
        if inv_script.is_file():
            import subprocess

            # Capture inventory stdout so this process emits only JSON on stdout.
            inv_proc = subprocess.run(
                [sys.executable, str(inv_script), "--root", args.root, "--output", str(inv_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            if inv_proc.returncode != 0 and inv_proc.stderr:
                print(inv_proc.stderr, file=sys.stderr)
            inv_path = inv_out

    code_root = Path(args.root) if args.root else None
    summary = evaluate_run(
        run_dir,
        inventory_path=inv_path,
        merge=not args.no_merge,
        as_of=as_of_date,
        code_root=code_root,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
