#!/usr/bin/env python3
"""Read-only privacy signal inventory for source repositories.

Reports relative path, line, category, and identifier name only.
Never returns source snippets or literal secret/PII values.

Default skips derived/vendor/build noise. Not a compliance verdict: follow
skills/.../references/signal-categories.md and never treat an empty scan after
skip as “no personal data”.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
SKIP_DIR_NAMES = {
    ".git",
    "node_modules",
    "bower_components",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "coverage",
    ".nyc_output",
    ".next",
    ".nuxt",
    ".output",
    ".svelte-kit",
    ".turbo",
    ".cache",
    "target",
    "vendor",
    "Pods",
    "Carthage",
    ".gradle",
    ".idea",
    ".dart_tool",
    ".pub-cache",
    "audit-runs",
    "privacy-audit",
    "security-audit",
    ".cursor",
    ".agents",
    "gen",
    "generated",
    "__generated__",
    "openapi-generator",
    "registry/sources",
    # Derived / historical data — not product source of truth.
    "backups",
    "tmp",
    "temp",
    "fixtures",
    "testdata",
    "dumps",
}

SKIP_PATH_PARTS = {
    "gen",
    "generated",
    "__generated__",
    "vendor",
    "node_modules",
    "bower_components",
    ".git",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "Pods",
    ".dart_tool",
    "privacy-audit",
    "security-audit",
    ".cursor",
    ".agents",
    "backups",
    "tmp",
    "temp",
    "fixtures",
    "testdata",
    "dumps",
}

SKIP_FILE_SUFFIXES = {
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".sqlite",
    ".db",
    ".bin",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".dump",
}

# Historical SQL dumps / deltas (live migrations/schema *.sql still scanned).
SKIP_SQL_NAME_MARKERS = ("delta", "backup", "dump")

SKIP_FILE_NAME_SUFFIXES = (
    # --- Go / protobuf / OpenAPI ---
    ".gen.go",
    ".generated.go",
    ".pb.go",
    "_generated.go",
    ".generated.ts",
    ".generated.js",
    ".generated.tsx",
    # --- Python protobuf / gRPC ---
    "_pb2.py",
    "_pb2_grpc.py",
    # --- Java / Kotlin protobuf ---
    ".pb.java",
    # --- Dart / Flutter ---
    ".g.dart",
    ".freezed.dart",
    # --- Rust prost / bindgen (target/ skipped; keep suffix for out-of-tree) ---
    ".rs.bk",
)

SCAN_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".rb",
    ".php",
    ".cs",
    ".swift",
    ".kt",
    ".scala",
    ".rs",
    ".sql",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".tf",
    ".md",
}

# Identifier-oriented patterns only (no value capture groups used in output).
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # ssn uses (?<![A-Za-z])ssn(?![A-Za-z]) so className does not match, but user_ssn does.
    ("pii_field", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:email|e_mail|phone|(?<![A-Za-z])ssn(?![A-Za-z])|national_id|passport|date_of_birth|\bdob\b|address_line|postal_code|zip_code|credit_card|card_number|iban|tax_id|\bdni\b|curp|\bcpf\b|\brfc\b)[A-Za-z0-9_]*)")),
    ("auth", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:password|passwd|password_hash|api_key|apikey|access_token|refresh_token|client_secret|private_key|bearer|oauth|session_id)[A-Za-z0-9_]*)")),
    ("tracking", re.compile(r"\b(gtag|google_analytics|segment\.track|mixpanel|amplitude|facebook_pixel|hotjar|fullstory|analytics\.track)\b", re.I)),
    ("storage", re.compile(r"\b(localStorage|sessionStorage|cookie|Cookies\.set|document\.cookie|s3\.put|blob\.upload|firestore|mongodb|postgres|redis)\b", re.I)),
    ("transfer", re.compile(r"\b(fetch\(|axios\.|http\.request|urllib|requests\.(get|post)|cross[-_]?border|transfer_mechanism)\b", re.I)),
    ("consent", re.compile(r"\b(consent|cookie_banner|opt[_-]?in|opt[_-]?out|gdpr_consent|tcf_|cmp_)\b", re.I)),
    ("logging", re.compile(r"\b(console\.log|logger\.(info|debug|warn|error)|winston|pino|log4j)\b", re.I)),
    ("crypto", re.compile(r"\b(encrypt|decrypt|AES|RSA|bcrypt|argon2|pbkdf2|crypto\.subtle|kms)\b", re.I)),
    # Bare "health" is excluded on purpose: health checks/probes are not health data.
    ("special_category", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:health_(?:data|record|condition|info)|medical|diagnos(?!tic)|patient|biometric|fingerprint|face_template|faceprint|genetic|religio|ethnic|racial_origin|sexual_orientation|trade_union|union_membership|political_(?:opinion|affiliation)|criminal_(?:record|conviction|history))[A-Za-z0-9_]*)")),
    # Bare "profiling" is excluded on purpose: performance profilers are not ADM.
    ("automated_decision", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:credit_score|risk_score|fraud_score|scoring_model|auto_?reject|auto_?approve|automated_decision|decision_engine|eligibility_(?:check|score|decision)|underwriting)[A-Za-z0-9_]*)")),
    ("minor_age", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:age_gate|age_verif|verify_age|is_minor|minor_account|child_account|kids_mode|parental_(?:consent|control)|guardian_consent|legal_guardian|under_?1[3-8]|coppa)[A-Za-z0-9_]*)")),
    ("privacy_notice", re.compile(r"(?i)(privacy[_-]?(?:policy|notice|statement)|aviso[_-]?(?:de[_-]?)?privacidad|pol[ií]tica[_-]?de[_-]?privacidad[e]?)")),
    ("incident", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:security_incident|incident_(?:report|register|log|response)|breach_(?:log|register|notification|report)|data_breach|pagerduty|opsgenie)[A-Za-z0-9_]*)")),
]

TOP_PATHS_PER_CATEGORY = 5


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.startswith(".")


def path_is_generated(path: Path, root: Path) -> bool:
    try:
        parts = set(path.relative_to(root).parts)
    except ValueError:
        parts = set(path.parts)
    if parts & SKIP_PATH_PARTS:
        return True
    name = path.name.lower()
    return any(name.endswith(suf) for suf in SKIP_FILE_NAME_SUFFIXES)


def is_noisy_sql_dump(name: str) -> bool:
    """Skip historical dump/delta SQL; keep live migration/schema SQL."""
    lower = name.lower()
    if not lower.endswith(".sql"):
        return False
    stem = lower[:-4]
    return any(marker in stem for marker in SKIP_SQL_NAME_MARKERS)


def should_skip_file(path: Path, root: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env"):
        return True
    if path_is_generated(path, root):
        return True
    if any(name.endswith(suf) for suf in SKIP_FILE_SUFFIXES):
        return True
    if is_noisy_sql_dump(name):
        return True
    if path.suffix.lower() not in SCAN_SUFFIXES:
        return True
    return False


_DERIVED_DIR_NAMES = frozenset(
    {"backups", "tmp", "temp", "fixtures", "testdata", "dumps", "privacy-audit", "security-audit"}
)


def iter_files(root: Path) -> tuple[list[Path], int]:
    """Return (scannable files, count of skipped derived dirs/files)."""
    files: list[Path] = []
    skipped_derived = 0
    for dirpath_str, dirnames, filenames in os.walk(root):
        kept: list[str] = []
        for d in dirnames:
            if should_skip_dir(d):
                if d in _DERIVED_DIR_NAMES:
                    skipped_derived += 1
                continue
            kept.append(d)
        dirnames[:] = kept
        dirpath = Path(dirpath_str)
        for filename in filenames:
            path = dirpath / filename
            if should_skip_file(path, root):
                name = path.name.lower()
                if name.endswith(".dump") or is_noisy_sql_dump(name):
                    skipped_derived += 1
                continue
            files.append(path)
    return files, skipped_derived


def scan_file(root: Path, path: Path) -> list[dict]:
    signals: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return signals
    rel = path.relative_to(root).as_posix()
    for line_no, line in enumerate(text.splitlines(), start=1):
        # Skip likely secret assignments entirely (do not report values).
        if re.search(r"(api[_-]?key|secret|token|password)\s*=\s*['\"][^'\"]+['\"]", line, re.I):
            m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*(?:key|secret|token|password)[A-Za-z0-9_]*)\b", line, re.I)
            if m:
                signals.append(
                    {
                        "path": rel,
                        "line": line_no,
                        "category": "auth",
                        "identifier": m.group(1),
                        "note": "assignment_site_identifier_only",
                    }
                )
            continue
        for category, pattern in PATTERNS:
            for match in pattern.finditer(line):
                ident = match.group(0)
                # Prefer the named identifier group when present.
                if match.lastindex:
                    ident = match.group(1) or ident
                signals.append(
                    {
                        "path": rel,
                        "line": line_no,
                        "category": category,
                        "identifier": ident[:128],
                    }
                )
    return signals


def summarize_by_category(signals: list[dict], top_n: int = TOP_PATHS_PER_CATEGORY) -> dict[str, dict]:
    by_cat: dict[str, list[dict]] = {}
    for sig in signals:
        by_cat.setdefault(sig["category"], []).append(sig)
    summary: dict[str, dict] = {}
    for cat, items in sorted(by_cat.items()):
        path_counts = Counter(i["path"] for i in items)
        summary[cat] = {
            "count": len(items),
            "unique_paths": len(path_counts),
            "top_paths": [
                {"path": path, "count": n} for path, n in path_counts.most_common(top_n)
            ],
        }
    return summary


def scan_repository(root: Path) -> dict:
    root = root.resolve()
    all_signals: list[dict] = []
    paths, skipped_derived = iter_files(root)
    for path in paths:
        all_signals.extend(scan_file(root, path))
    files_scanned = len(paths)
    by_category = summarize_by_category(all_signals)
    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "skipped_derived": skipped_derived,
        "signal_count": len(all_signals),
        "by_category": by_category,
        "signals": all_signals,
        "disclaimer": (
            "Signals are heuristic leads for human investigation only. "
            "They are not proof of personal data processing or legal compliance. "
            "If owned contract or behavior exists only under skipped paths, do not "
            "treat an empty inventory as clean — see skill signal-categories policy."
        ),
        "exclusions": {
            "dirs": sorted(SKIP_DIR_NAMES),
            "path_parts": sorted(SKIP_PATH_PARTS),
            "generated_name_suffixes": list(SKIP_FILE_NAME_SUFFIXES),
            "sql_name_markers": list(SKIP_SQL_NAME_MARKERS),
            "policy": (
                "Skip third-party, build output, dumb generated stubs, and derived "
                "data (backups/dumps/fixtures/tmp) when owned code/spec covers the "
                "same contract; otherwise inspect or needs_manual."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only privacy signal inventory")
    parser.add_argument("--root", required=True, help="Repository root to scan")
    parser.add_argument("--output", required=True, help="JSON output path")
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.is_dir():
        print(f"error: root is not a directory: {root}", file=sys.stderr)
        return 2

    result = scan_repository(root)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out} ({result['signal_count']} signals from {result['files_scanned']} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
