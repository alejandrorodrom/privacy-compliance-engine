#!/usr/bin/env python3
"""Resolve the privacy-compliance engine root across install layouts.

Order:
1. PRIVACY_ENGINE_ROOT (explicit)
2. PLUGIN_ROOT / CLAUDE_PLUGIN_ROOT (agent plugin installs) when they contain registry/
3. Layout detection from this file's location (…/engine/scripts/ or monorepo scripts/)
4. Walk parents for registry/catalog.json
"""

from __future__ import annotations

import os
from pathlib import Path

_MARKER = Path("registry") / "catalog.json"


def _looks_like_engine(path: Path) -> bool:
    return (path / _MARKER).is_file()


def resolve_engine_root(start: Path | None = None) -> Path:
    env = (os.environ.get("PRIVACY_ENGINE_ROOT") or "").strip()
    if env:
        candidate = Path(env).expanduser().resolve()
        if _looks_like_engine(candidate):
            return candidate

    for key in ("PLUGIN_ROOT", "CLAUDE_PLUGIN_ROOT"):
        raw = (os.environ.get(key) or "").strip()
        if not raw:
            continue
        candidate = Path(raw).expanduser().resolve()
        if _looks_like_engine(candidate):
            return candidate

    here = (start or Path(__file__)).resolve()
    if here.is_file():
        here = here.parent

    # Installed layout: <skill>/engine/scripts/engine_paths.py → engine/.
    if here.name == "scripts" and here.parent.name == "engine" and _looks_like_engine(here.parent):
        return here.parent

    # Monorepo layout: <repo>/scripts/engine_paths.py → repo root.
    if here.name == "scripts" and _looks_like_engine(here.parent):
        return here.parent

    # Nested under skill/engine without being in scripts/.
    for parent in [here, *here.parents]:
        if parent.name == "engine" and _looks_like_engine(parent):
            return parent
        if _looks_like_engine(parent):
            return parent

    raise FileNotFoundError(
        "Could not resolve ENGINE_ROOT (set PRIVACY_ENGINE_ROOT or install the skill runtime)."
    )


def engine_marker_payload(version: str = "1.0.0") -> dict:
    return {
        "name": "privacy-compliance-engine",
        "version": version,
        "layout": "skill-engine-bundle",
        "note": "Artifacts belong in the audited repo under privacy-audit/, not here.",
    }


if __name__ == "__main__":
    print(resolve_engine_root())
