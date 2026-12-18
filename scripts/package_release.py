#!/usr/bin/env python3
"""Package skill, plugin, and starter zip artifacts."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
VERSION = "1.1.0"
SKILL_NAME = "global-privacy-compliance-auditor"
ESSENTIAL_SCRIPTS = (
    "write_audit_artifact.py",
    "engine_paths.py",
    "evaluate_obligations.py",
    "inspection_runtime.py",
    "suggest_platforms.py",
)


def engine_script_names() -> tuple[str, ...]:
    libs = sorted(p.name for p in (ROOT / "scripts").glob("*_inspection_fixture_lib.py"))
    return ESSENTIAL_SCRIPTS + tuple(libs)


def should_exclude_starter(path: Path) -> bool:
    rel = path.relative_to(ROOT).as_posix()
    parts = set(path.relative_to(ROOT).parts)
    if parts & {".git", "node_modules", "__pycache__", ".venv"}:
        return True
    if rel.startswith("dist/") or rel == "dist":
        return True
    if rel.startswith("audit-runs/") or rel.startswith("privacy-audit/"):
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


def _copy_registry(dest_registry: Path) -> None:
    if dest_registry.exists():
        shutil.rmtree(dest_registry)
    dest_registry.mkdir(parents=True, exist_ok=True)
    src = ROOT / "registry"
    for name in ("catalog.json", "jurisdictions", "frameworks", "platforms"):
        item = src / name
        if item.is_file():
            shutil.copy2(item, dest_registry / name)
        elif item.is_dir():
            shutil.copytree(item, dest_registry / name)
    sources = dest_registry / "sources"
    sources.mkdir(exist_ok=True)
    keep = src / "sources" / ".gitkeep"
    if keep.is_file():
        shutil.copy2(keep, sources / ".gitkeep")
    else:
        (sources / ".gitkeep").write_text("", encoding="utf-8")


def _materialize_skill_with_engine(staging: Path) -> Path:
    """Build skill tree + engine/ runtime under staging/<skill-name>/."""
    skill_dest = staging / SKILL_NAME
    if skill_dest.exists():
        shutil.rmtree(skill_dest)
    shutil.copytree(ROOT / "skills" / SKILL_NAME, skill_dest)
    engine = skill_dest / "engine"
    engine.mkdir(parents=True, exist_ok=True)
    _copy_registry(engine / "registry")
    shutil.copytree(ROOT / "collectors", engine / "collectors")
    scripts = engine / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    for name in engine_script_names():
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    marker = {
        "name": "privacy-compliance-engine",
        "version": VERSION,
        "layout": "skill-engine-bundle",
        "note": "Write audit artifacts under the audited repo: privacy-audit/run-<id>/",
    }
    (engine / "ENGINE_ROOT.json").write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
    return skill_dest


def _iter_files(root: Path) -> list[Path]:
    return [p for p in root.rglob("*") if p.is_file()]


def package_skill() -> Path:
    out = DIST / f"global-privacy-compliance-auditor-skill-{VERSION}.zip"
    staging = DIST / "_staging_skill"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)
    skill_dest = _materialize_skill_with_engine(staging)
    pairs = [
        (path, (Path(SKILL_NAME) / path.relative_to(skill_dest)).as_posix())
        for path in _iter_files(skill_dest)
    ]
    zip_paths(out, pairs)
    shutil.rmtree(staging)
    return out


def package_plugin() -> Path:
    out = DIST / f"global-privacy-compliance-auditor-plugin-{VERSION}.zip"
    staging = DIST / "_staging_plugin"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)

    pairs: list[tuple[Path, str]] = []
    for rel in (
        "plugin.json",
        "gemini-extension.json",
        "mcp.json",
        ".mcp.json",
        ".cursor-plugin/plugin.json",
        ".cursor-plugin/marketplace.json",
        ".codex-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".github/plugin/marketplace.json",
        ".agents/plugins/marketplace.json",
        ".antigravity-plugin/plugin.json",
        ".devin-plugin/plugin.json",
        "assets/logo.svg",
        "assets/logo.png",
        "assets/screenshots/questionnaire.png",
        "assets/screenshots/compliance-report.png",
    ):
        src = ROOT / rel
        if src.is_file():
            pairs.append((src, rel))

    skill_dest = _materialize_skill_with_engine(staging)
    for path in _iter_files(skill_dest):
        arc = Path("skills") / SKILL_NAME / path.relative_to(skill_dest)
        pairs.append((path, arc.as_posix()))

    # Full engine also at plugin root so PLUGIN_ROOT resolves registry/.
    plugin_engine = staging / "plugin_root"
    plugin_engine.mkdir(parents=True, exist_ok=True)
    _copy_registry(plugin_engine / "registry")
    shutil.copytree(ROOT / "collectors", plugin_engine / "collectors")
    (plugin_engine / "scripts").mkdir(parents=True, exist_ok=True)
    for name in engine_script_names():
        shutil.copy2(ROOT / "scripts" / name, plugin_engine / "scripts" / name)
    for path in _iter_files(plugin_engine):
        pairs.append((path, path.relative_to(plugin_engine).as_posix()))

    zip_paths(out, pairs)
    shutil.rmtree(staging)
    return out


def package_starter() -> Path:
    out = DIST / f"global-privacy-auditor-starter-{VERSION}.zip"
    pairs = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if should_exclude_starter(path):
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
