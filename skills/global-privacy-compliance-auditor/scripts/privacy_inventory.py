#!/usr/bin/env python3
"""Read-only privacy signal inventory for source repositories.

Reports relative path, line, category, and identifier name only.
Never returns source snippets or literal secret/PII values.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Iterable

SKIP_DIR_NAMES = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "coverage",
    ".next",
    "target",
    "vendor",
    "audit-runs",
    "registry/sources",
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
}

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

# identifier-oriented patterns only (no value capture groups used in output)
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pii_field", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:email|e_mail|phone|ssn|national_id|passport|date_of_birth|\bdob\b|address_line|postal_code|zip_code|credit_card|card_number|iban|tax_id|\bdni\b|curp|\bcpf\b|\brfc\b)[A-Za-z0-9_]*)")),
    ("auth", re.compile(r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_]*(?:password|passwd|password_hash|api_key|apikey|access_token|refresh_token|client_secret|private_key|bearer|oauth|session_id)[A-Za-z0-9_]*)")),
    ("tracking", re.compile(r"\b(gtag|google_analytics|segment\.track|mixpanel|amplitude|facebook_pixel|hotjar|fullstory|analytics\.track)\b", re.I)),
    ("storage", re.compile(r"\b(localStorage|sessionStorage|cookie|Cookies\.set|document\.cookie|s3\.put|blob\.upload|firestore|mongodb|postgres|redis)\b", re.I)),
    ("transfer", re.compile(r"\b(fetch\(|axios\.|http\.request|urllib|requests\.(get|post)|cross[-_]?border|transfer_mechanism)\b", re.I)),
    ("consent", re.compile(r"\b(consent|cookie_banner|opt[_-]?in|opt[_-]?out|gdpr_consent|tcf_|cmp_)\b", re.I)),
    ("logging", re.compile(r"\b(console\.log|logger\.(info|debug|warn|error)|winston|pino|log4j)\b", re.I)),
    ("crypto", re.compile(r"\b(encrypt|decrypt|AES|RSA|bcrypt|argon2|pbkdf2|crypto\.subtle|kms)\b", re.I)),
]


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.startswith(".")


def should_skip_file(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env"):
        return True
    if any(name.endswith(suf) for suf in SKIP_FILE_SUFFIXES):
        return True
    if path.suffix.lower() not in SCAN_SUFFIXES:
        return True
    return False


def iter_files(root: Path) -> Iterable[Path]:
    for dirpath_str, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not should_skip_dir(d)]
        dirpath = Path(dirpath_str)
        for filename in filenames:
            path = dirpath / filename
            if should_skip_file(path):
                continue
            yield path


def scan_file(root: Path, path: Path) -> list[dict]:
    signals: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return signals
    rel = path.relative_to(root).as_posix()
    for line_no, line in enumerate(text.splitlines(), start=1):
        # Skip likely secret assignments entirely (do not report values)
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
                # Prefer named identifier group when present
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


def scan_repository(root: Path) -> dict:
    root = root.resolve()
    all_signals: list[dict] = []
    files_scanned = 0
    for path in iter_files(root):
        files_scanned += 1
        all_signals.extend(scan_file(root, path))
    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "signal_count": len(all_signals),
        "signals": all_signals,
        "disclaimer": (
            "Signals are heuristic leads for human investigation only. "
            "They are not proof of personal data processing or legal compliance."
        ),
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
