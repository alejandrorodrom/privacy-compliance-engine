"""Base helpers for read-only platform collectors."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


@dataclass
class CheckResult:
    check_id: str
    status: str  # pass|fail|gap|not_collected|stub
    summary: str
    evidence: dict[str, Any]


def probe_command(command: str) -> tuple[bool, str]:
    """Run a probe command; never print secrets. Returns (ok, sanitized_note)."""
    if not command:
        return False, "no_probe_configured"
    parts = command.split()
    binary = parts[0]
    if binary in {"ssh"}:
        # Do not open network SSH during default probes in CI
        return False, "ssh_probe_skipped_in_default_collector"
    if shutil.which(binary) is None and binary not in {"npx"}:
        # npx may exist via npm path; still try
        if binary != "npx":
            return False, f"binary_missing:{binary}"
    try:
        proc = subprocess.run(
            parts,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        ok = proc.returncode == 0
        # Do not return stdout (may contain emails/account ids beyond need)
        return ok, f"exit:{proc.returncode}"
    except Exception as exc:  # noqa: BLE001
        return False, f"error:{type(exc).__name__}"


def load_platform(root: Path, platform_id: str) -> dict:
    path = root / "registry" / "platforms" / f"{platform_id}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def write_check(run_platform_dir: Path, result: CheckResult) -> None:
    run_platform_dir.mkdir(parents=True, exist_ok=True)
    checks = run_platform_dir / "checks"
    checks.mkdir(exist_ok=True)
    path = checks / f"{result.check_id}.json"
    path.write_text(json.dumps(asdict(result), indent=2) + "\n", encoding="utf-8")
