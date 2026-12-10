"""DigitalOcean collector — read-only session probe + registry checks."""

from __future__ import annotations

from pathlib import Path

from .runner import collect_platform


def collect(out_dir: Path) -> dict:
    return collect_platform("digitalocean", out_dir)
