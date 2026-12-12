#!/usr/bin/env python3
"""Detect whether a push should create a vX.Y.Z tag and emit GitHub Actions outputs.

Canonical version source: pyproject.toml [project].version

Exit codes:
  0 — always (use outputs.should_tag true/false); non-zero only on validation errors
    when a version bump was requested.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_RE = re.compile(r"^version\s*=\s*\"([^\"]+)\"\s*$", re.M)
CHANGELOG_HEADING_RE = re.compile(
    r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\](?:\s+[—–-].*)?\s*$",
    re.M,
)

# Product version must stay in sync across these files (path, how to read).
SYNC_FILES: list[tuple[str, str]] = [
    ("pyproject.toml", "pyproject"),
    ("plugin.json", "json_version"),
    (".cursor-plugin/plugin.json", "json_version"),
    (".claude-plugin/plugin.json", "json_version"),
    (".codex-plugin/plugin.json", "json_version"),
    ("gemini-extension.json", "json_version"),
    ("mcp-server/package.json", "json_version"),
    ("scripts/package_release.py", "python_version_const"),
    ("scripts/install_skill.py", "python_version_const"),
]


def _git(*args: str, check: bool = True) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode, result.args, result.stdout, result.stderr
        )
    return (result.stdout or "").strip()


def _read_text_at(ref: str | None, rel: str) -> str | None:
    if ref is None:
        path = ROOT / rel
        return path.read_text(encoding="utf-8") if path.is_file() else None
    result = subprocess.run(
        ["git", "show", f"{ref}:{rel}"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout


def _parse_version(kind: str, text: str) -> str | None:
    if kind == "pyproject":
        m = VERSION_RE.search(text)
        return m.group(1) if m else None
    if kind == "json_version":
        data = json.loads(text)
        value = data.get("version")
        return value if isinstance(value, str) else None
    if kind == "python_version_const":
        m = re.search(r'^VERSION\s*=\s*"([^"]+)"\s*$', text, re.M)
        return m.group(1) if m else None
    raise ValueError(kind)


def version_at(ref: str | None) -> str | None:
    text = _read_text_at(ref, "pyproject.toml")
    if text is None:
        return None
    return _parse_version("pyproject", text)


def changelog_has_version(text: str, version: str) -> bool:
    return any(m.group(1) == version for m in CHANGELOG_HEADING_RE.finditer(text))


def extract_changelog_section(text: str, version: str) -> str:
    """Return only the ## [version] section (heading + body), nothing else."""
    pattern = re.compile(
        rf"^## \[{re.escape(version)}\](?:\s+[—–-].*)?\s*$",
        re.M,
    )
    match = pattern.search(text)
    if not match:
        return ""
    start = match.start()
    after = match.end()
    next_h = re.search(r"^##\s+", text[after:], re.M)
    end = after + next_h.start() if next_h else len(text)
    return text[start:end].strip() + "\n"


def extract_changelog_notes(text: str, version: str) -> str:
    """Compatibility alias: same as extract_changelog_section."""
    return extract_changelog_section(text, version)


def changed_files(base: str, head: str) -> set[str]:
    out = _git("diff", "--name-only", f"{base}..{head}")
    return {line for line in out.splitlines() if line}


def check_sync(version: str, ref: str | None = None) -> list[str]:
    errors: list[str] = []
    for rel, kind in SYNC_FILES:
        text = _read_text_at(ref, rel)
        if text is None:
            errors.append(f"missing {rel}")
            continue
        found = _parse_version(kind, text)
        if found != version:
            errors.append(f"{rel}: expected {version!r}, found {found!r}")
    return errors


def emit_output(key: str, value: str) -> None:
    print(f"{key}={value}")
    raw = os.environ.get("GITHUB_OUTPUT")
    if not raw:
        return
    with Path(raw).open("a", encoding="utf-8") as fh:
        if "\n" in value:
            fh.write(f"{key}<<EOF\n{value}EOF\n")
        else:
            fh.write(f"{key}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base",
        default="",
        help="Previous commit SHA (defaults to HEAD^ when available)",
    )
    parser.add_argument("--head", default="HEAD", help="Commit to evaluate")
    parser.add_argument(
        "--require-changelog-path-change",
        action="store_true",
        help="Require CHANGELOG.md in the push diff (recommended on CI)",
    )
    parser.add_argument(
        "--notes-file",
        default="",
        help="When tagging, write changelog notes for this version to this path",
    )
    parser.add_argument(
        "--allow-unchanged-version",
        action="store_true",
        help=(
            "Tag the current pyproject version even if it did not change in this "
            "commit (for workflow_dispatch recovery when a tag was never created)"
        ),
    )
    args = parser.parse_args()

    head = args.head
    base = args.base
    if not base:
        try:
            base = _git("rev-parse", f"{head}^")
        except subprocess.CalledProcessError:
            base = ""

    version = version_at(head)
    if not version:
        print("error: could not read version from pyproject.toml", file=sys.stderr)
        return 1

    prev = version_at(base) if base else None
    version_changed = prev is None or prev != version

    changelog_text = _read_text_at(head, "CHANGELOG.md")
    if changelog_text is None:
        if version_changed or args.allow_unchanged_version:
            print("error: version bump/tag requested but CHANGELOG.md is missing", file=sys.stderr)
            return 1
        emit_output("should_tag", "false")
        emit_output("reason", "no_changelog")
        emit_output("version", version)
        return 0

    files = changed_files(base, head) if base else {"CHANGELOG.md", "pyproject.toml"}
    changelog_touched = "CHANGELOG.md" in files
    has_heading = changelog_has_version(changelog_text, version)

    if not version_changed and not args.allow_unchanged_version:
        emit_output("should_tag", "false")
        emit_output("reason", "version_unchanged")
        emit_output("version", version)
        return 0

    if (
        version_changed
        and args.require_changelog_path_change
        and not changelog_touched
        and not args.allow_unchanged_version
    ):
        print(
            "error: version bumped but CHANGELOG.md was not modified in this push",
            file=sys.stderr,
        )
        return 1

    if not has_heading:
        print(
            f"error: CHANGELOG.md has no '## [{version}]' section",
            file=sys.stderr,
        )
        return 1

    sync_errors = check_sync(version, ref=head)
    if sync_errors:
        print("error: version sync failed:", file=sys.stderr)
        for err in sync_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    tag = f"v{version}"
    notes = extract_changelog_section(changelog_text, version)
    if not notes.strip():
        print(
            f"error: extracted CHANGELOG section for {version} is empty",
            file=sys.stderr,
        )
        return 1
    if args.notes_file:
        notes_path = Path(args.notes_file)
        notes_path.parent.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(notes, encoding="utf-8")
    emit_output("should_tag", "true")
    emit_output(
        "reason",
        "version_bump" if version_changed else "manual_or_missing_tag",
    )
    emit_output("version", version)
    emit_output("tag", tag)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
