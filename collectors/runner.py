#!/usr/bin/env python3
"""Run platform collectors based on registry profiles."""

from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
from typing import Any

try:
    from .base import (
        CheckResult,
        Handler,
        load_platform,
        not_collected,
        probe_command,
        reset_collector_context,
        set_collector_context,
        write_check,
    )
except ImportError:  # script-style: python3 collectors/runner.py
    from base import (
        CheckResult,
        Handler,
        load_platform,
        not_collected,
        probe_command,
        reset_collector_context,
        set_collector_context,
        write_check,
    )

def _resolve_engine_root() -> Path:
    """Prefer shared resolver; fall back to collectors/ parent (monorepo or skill/engine/)."""
    try:
        import sys

        scripts = Path(__file__).resolve().parents[1] / "scripts"
        if scripts.is_dir() and str(scripts) not in sys.path:
            sys.path.insert(0, str(scripts))
        from engine_paths import resolve_engine_root

        return resolve_engine_root()
    except Exception:
        return Path(__file__).resolve().parents[1]


ROOT = _resolve_engine_root()


def _load_handlers(platform_id: str) -> dict[str, Handler]:
    try:
        mod = importlib.import_module(f"collectors.{platform_id}")
    except ImportError:
        try:
            mod = importlib.import_module(platform_id)
        except ImportError:
            return {}
    handlers = getattr(mod, "HANDLERS", None)
    return dict(handlers) if isinstance(handlers, dict) else {}


def collect_platform(
    platform_id: str,
    out_dir: Path,
    *,
    offline: bool = False,
    inventory_path: Path | str | None = None,
    scan_root: Path | str | None = None,
) -> dict[str, Any]:
    set_collector_context(offline=offline, inventory_path=inventory_path, scan_root=scan_root)
    try:
        profile = load_platform(ROOT, platform_id)
        probe = profile["access_profile"]["probe"]
        access_ok, note = probe_command(probe)
        access = {
            "platform_id": platform_id,
            "access_available": access_ok,
            "probe": probe,
            "note": note,
            "secret_material": "never_captured",
            "env_values_read": False,
            "env_usage_audited": True,
            "checks_planned": [c["id"] for c in profile.get("checks", [])],
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "access.json").write_text(json.dumps(access, indent=2) + "\n", encoding="utf-8")

        handlers = _load_handlers(platform_id)
        allow_without_access = platform_id == "vps"

        results: list[CheckResult] = []
        for check in profile.get("checks", []):
            check_id = check["id"]
            if not access_ok and not allow_without_access:
                result = not_collected(
                    check_id,
                    "No usable session access. Ask user to renew login or continue with gap.",
                    probe_note=note,
                    privacy_signals=check.get("privacy_signals", []),
                    would_collect=check.get("description_en"),
                )
            elif check.get("collector_status") == "stub":
                result = CheckResult(
                    check_id=check_id,
                    status="stub",
                    summary="Collector stub: access present but check not fully implemented yet.",
                    evidence={"collector_status": "stub"},
                )
            elif check_id in handlers:
                try:
                    result = handlers[check_id](profile, access_ok)
                except Exception as exc:  # noqa: BLE001
                    result = CheckResult(
                        check_id=check_id,
                        status="gap",
                        summary=f"Collector error ({type(exc).__name__}); treat as incomplete evidence.",
                        evidence={"error_type": type(exc).__name__},
                    )
            else:
                result = CheckResult(
                    check_id=check_id,
                    status="gap",
                    summary="No deep handler registered for this check id.",
                    evidence={"handler_missing": True, "control_ids": check.get("control_ids", [])},
                )
            write_check(out_dir, result)
            results.append(result)

        return {
            "access": access,
            "checks": [r.check_id for r in results],
            "statuses": {r.check_id: r.status for r in results},
        }
    finally:
        reset_collector_context()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", required=True)
    parser.add_argument("--out", required=True, help="Output directory for platform artifacts")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live CLI probes (tests / air-gapped). Not read from environment.",
    )
    parser.add_argument(
        "--inventory",
        default=None,
        help="Optional path to VPS inventory JSON (explicit flag; never from env vars).",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Repository root to audit env *usage* (names/patterns only; never values).",
    )
    args = parser.parse_args()
    summary = collect_platform(
        args.platform,
        Path(args.out),
        offline=args.offline,
        inventory_path=args.inventory,
        scan_root=args.root,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
