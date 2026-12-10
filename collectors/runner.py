#!/usr/bin/env python3
"""Run platform collectors based on registry profiles."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

try:
    from .base import CheckResult, load_platform, probe_command, write_check
except ImportError:  # script-style: python3 collectors/runner.py
    from base import CheckResult, load_platform, probe_command, write_check

ROOT = Path(__file__).resolve().parents[1]


def collect_platform(platform_id: str, out_dir: Path) -> dict:
    profile = load_platform(ROOT, platform_id)
    probe = profile["access_profile"]["probe"]
    access_ok, note = probe_command(probe)
    access = {
        "platform_id": platform_id,
        "access_available": access_ok,
        "probe": probe,
        "note": note,
        "secret_material": "never_captured",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "access.json").write_text(json.dumps(access, indent=2) + "\n", encoding="utf-8")

    results = []
    for check in profile.get("checks", []):
        if not access_ok:
            result = CheckResult(
                check_id=check["id"],
                status="not_collected",
                summary="No usable session access. Ask user to renew login or continue with gap.",
                evidence={"access_available": False},
            )
        elif check.get("collector_status") == "stub":
            result = CheckResult(
                check_id=check["id"],
                status="stub",
                summary="Collector stub: access present but check not fully implemented yet.",
                evidence={"collector_status": "stub"},
            )
        else:
            result = CheckResult(
                check_id=check["id"],
                status="pass",
                summary=(
                    "Session probe succeeded. Detailed resource enumeration is limited in this starter; "
                    "treat as access-validated lead for deeper manual/API review."
                ),
                evidence={"probe_ok": True, "control_ids": check.get("control_ids", [])},
            )
        write_check(out_dir, result)
        results.append(result)
    return {"access": access, "checks": [r.check_id for r in results]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", required=True)
    parser.add_argument("--out", required=True, help="Output directory for platform artifacts")
    args = parser.parse_args()
    summary = collect_platform(args.platform, Path(args.out))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
