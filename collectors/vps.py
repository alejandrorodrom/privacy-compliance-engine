"""Generic VPS collector — SSH probe skipped by default; ASVS/CIS-oriented gaps."""

from __future__ import annotations

from pathlib import Path

from .runner import collect_platform


def collect(out_dir: Path) -> dict:
    return collect_platform("vps", out_dir)
