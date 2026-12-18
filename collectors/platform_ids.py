"""Validate and resolve mapped platform ids (no path traversal / arbitrary import)."""

from __future__ import annotations

import re
from pathlib import Path

PLATFORM_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


class InvalidPlatformIdError(ValueError):
    """Raised when a platform id is malformed or not under registry/platforms/."""


def listed_platform_ids(engine_root: Path) -> frozenset[str]:
    platforms_dir = (Path(engine_root) / "registry" / "platforms").resolve()
    if not platforms_dir.is_dir():
        return frozenset()
    return frozenset(p.stem for p in platforms_dir.glob("*.json") if p.is_file())


def validate_platform_id(platform_id: str, engine_root: Path) -> str:
    """Return a safe platform id or raise InvalidPlatformIdError."""
    pid = (platform_id or "").strip()
    if not PLATFORM_ID_RE.fullmatch(pid):
        raise InvalidPlatformIdError(f"invalid_platform_id:{platform_id!r}")
    if pid not in listed_platform_ids(engine_root):
        raise InvalidPlatformIdError(f"unknown_platform_id:{pid}")
    return pid


def platform_json_path(engine_root: Path, platform_id: str) -> Path:
    """Resolve ``registry/platforms/<id>.json`` confined under that directory."""
    pid = validate_platform_id(platform_id, engine_root)
    platforms_dir = (Path(engine_root) / "registry" / "platforms").resolve()
    path = (platforms_dir / f"{pid}.json").resolve()
    if not str(path).startswith(str(platforms_dir) + "/") and path != platforms_dir:
        # Also allow exact file under platforms_dir on platforms where sep differs.
        try:
            path.relative_to(platforms_dir)
        except ValueError as exc:
            raise InvalidPlatformIdError(f"platform_path_escape:{platform_id!r}") from exc
    if not path.is_file():
        raise InvalidPlatformIdError(f"platform_json_missing:{pid}")
    return path
