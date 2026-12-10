#!/usr/bin/env python3
"""Package skill, plugin, and starter zip artifacts."""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
VERSION = "0.1.0"

EXCLUDE_PARTS = {
    ".git",
    "node_modules",
    "dist",
    "__pycache__",
    ".venv",
    "audit-runs",
    "registry/sources",
    "mcp-server/node_modules",
    "mcp-server/dist",
}


def should_exclude(path: Path) -> bool:
    rel = path.relative_to(ROOT).as_posix()
    parts = set(path.relative_to(ROOT).parts)
    if parts & {".git", "node_modules", "__pycache__", ".venv"}:
        return True
    if rel.startswith("dist/") or rel == "dist":
        return True
    if rel.startswith("audit-runs/"):
        return True
    if rel.startswith("registry/sources/") and path.name != ".gitkeep":
        return True
    if rel.startswith("mcp-server/node_modules/") or rel.startswith("mcp-server/dist/"):
        return True
    return False


def zip_paths(zip_path: Path, pairs: list[tuple[Path, str]]) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src, arc in pairs:
            zf.write(src, arcname=arc)


def package_skill() -> Path:
    out = DIST / f"global-privacy-compliance-auditor-skill-{VERSION}.zip"
    pairs = []
    skill = ROOT / "skills" / "global-privacy-compliance-auditor"
    for path in skill.rglob("*"):
        if path.is_file():
            arc = Path("global-privacy-compliance-auditor") / path.relative_to(skill)
            pairs.append((path, arc.as_posix()))
    zip_paths(out, pairs)
    return out


def package_plugin() -> Path:
    out = DIST / f"global-privacy-compliance-auditor-plugin-{VERSION}.zip"
    pairs = [(ROOT / "plugin.json", "plugin.json")]
    skill = ROOT / "skills" / "global-privacy-compliance-auditor"
    for path in skill.rglob("*"):
        if path.is_file():
            arc = Path("skills/global-privacy-compliance-auditor") / path.relative_to(skill)
            pairs.append((path, arc.as_posix()))
    zip_paths(out, pairs)
    return out


def package_starter() -> Path:
    out = DIST / f"global-privacy-auditor-starter-{VERSION}.zip"
    pairs = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if should_exclude(path):
            continue
        pairs.append((path, path.relative_to(ROOT).as_posix()))
    zip_paths(out, pairs)
    return out


def main() -> int:
    DIST.mkdir(exist_ok=True)
    artifacts = [package_skill(), package_plugin(), package_starter()]
    for art in artifacts:
        print(art)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
