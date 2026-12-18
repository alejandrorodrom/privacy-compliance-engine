#!/usr/bin/env python3
"""Run platform collectors based on registry profiles."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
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
        skipped_by_user,
        tooling_incomplete,
        write_check,
    )
except ImportError:  # Script-style: ``python3 collectors/runner.py``.
    from base import (
        CheckResult,
        Handler,
        load_platform,
        not_collected,
        probe_command,
        reset_collector_context,
        set_collector_context,
        skipped_by_user,
        tooling_incomplete,
        write_check,
    )


def _resolve_engine_root() -> Path:
    """Prefer shared resolver; fall back to collectors/ parent (monorepo or skill/engine/)."""
    try:
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        if scripts.is_dir() and str(scripts) not in sys.path:
            sys.path.insert(0, str(scripts))
        from engine_paths import resolve_engine_root

        return resolve_engine_root()
    except Exception:
        return Path(__file__).resolve().parents[1]


ROOT = _resolve_engine_root()


def _ensure_collector_import_paths() -> None:
    """Make `collectors.*` and flat `platform_id` imports reliable from engine/ or monorepo."""
    engine_root = Path(__file__).resolve().parents[1]
    collectors_dir = Path(__file__).resolve().parent
    for path in (engine_root, collectors_dir):
        s = str(path)
        if s not in sys.path:
            sys.path.insert(0, s)


def _handler_import_order(platform_id: str) -> list[str]:
    """Prefer the import style that matches how this runner bound ``base``.

    Script invocation (``python3 collectors/runner.py``) binds flat ``base``.
    Package invocation binds ``collectors.base``. Loading handlers the other way
    used to desync ``--allow-api-token-reads`` (mirrored now; order still helps).
    """
    package_name = f"collectors.{platform_id}"
    flat_name = platform_id
    if __name__.startswith("collectors."):
        return [package_name, flat_name]
    return [flat_name, package_name]


def _load_handlers(platform_id: str) -> tuple[dict[str, Handler], str | None]:
    """Return (handlers, import_error_note). Platform id must already be validated."""
    _ensure_collector_import_paths()
    errors: list[str] = []
    mod = None
    for name in _handler_import_order(platform_id):
        try:
            mod = importlib.import_module(name)
            break
        except ImportError as exc:
            errors.append(f"{name}:{type(exc).__name__}")
    if mod is None:
        return {}, ";".join(errors) or "import_failed"
    handlers = getattr(mod, "HANDLERS", None)
    if not isinstance(handlers, dict):
        return {}, f"no_HANDLERS:{platform_id}"
    return dict(handlers), None


def collect_platform(
    platform_id: str,
    out_dir: Path,
    *,
    offline: bool = False,
    inventory_path: Path | str | None = None,
    scan_root: Path | str | None = None,
    user_decision: str | None = None,
    allow_api_token_reads: bool = False,
    trust_repo_local_bin: bool = False,
) -> dict[str, Any]:
    """Collect platform checks.

    ``user_decision`` (optional): ``skipped_by_user`` marks all checks skipped after the
    agent asked and the user declined access; ``retry`` is informational only.

    ``allow_api_token_reads`` (default False): child CLIs may inherit API tokens from the
    user shell; Python never reads token values.

    ``trust_repo_local_bin`` (default False): allow executing ``node_modules/.bin`` from
    the audited repo. Off by default — untrusted audit targets must not supply CLIs.
    """
    try:
        from collectors.platform_ids import InvalidPlatformIdError, validate_platform_id
    except ImportError:
        from platform_ids import InvalidPlatformIdError, validate_platform_id

    try:
        platform_id = validate_platform_id(platform_id, ROOT)
    except InvalidPlatformIdError as exc:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        access = {
            "platform_id": platform_id,
            "access_available": False,
            "note": str(exc),
            "secret_material": "never_captured",
            "env_values_read": False,
        }
        (out_dir / "access.json").write_text(json.dumps(access, indent=2) + "\n", encoding="utf-8")
        summary = {
            "platform_id": platform_id,
            "access": access,
            "checks": [],
            "statuses": {},
            "error": str(exc),
        }
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        return summary

    set_collector_context(
        offline=offline,
        inventory_path=inventory_path,
        scan_root=scan_root,
        allow_api_token_reads=allow_api_token_reads,
        trust_repo_local_bin=trust_repo_local_bin,
    )
    try:
        profile = load_platform(ROOT, platform_id)
        probe = profile["access_profile"]["probe"]
        access_ok, note = probe_command(probe)
        handlers, handlers_error = _load_handlers(platform_id)
        access: dict[str, Any] = {
            "platform_id": platform_id,
            "access_available": access_ok,
            "probe": probe,
            "note": note,
            "secret_material": "never_captured",
            "env_values_read": False,
            "env_usage_audited": True,
            "api_token_reads": "enabled" if allow_api_token_reads else "disabled",
            "checks_planned": [c["id"] for c in profile.get("checks", [])],
            "handlers_loaded": len(handlers),
        }
        if handlers_error:
            access["handlers_import_error"] = handlers_error
        if user_decision:
            access["user_decision"] = user_decision
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "access.json").write_text(json.dumps(access, indent=2) + "\n", encoding="utf-8")

        allow_without_access = platform_id == "vps"
        skip_all = user_decision == "skipped_by_user"

        results: list[CheckResult] = []
        for check in profile.get("checks", []):
            check_id = check["id"]
            if skip_all:
                result = skipped_by_user(
                    check_id,
                    "User chose to skip this platform block after access prompt.",
                    probe_note=note,
                    privacy_signals=check.get("privacy_signals", []),
                )
            elif not access_ok and not allow_without_access:
                result = not_collected(
                    check_id,
                    "No usable session access. Ask user to renew login or skip this block.",
                    probe_note=note,
                    privacy_signals=check.get("privacy_signals", []),
                    would_collect=check.get("description_en"),
                )
            elif check.get("collector_status") == "stub":
                result = tooling_incomplete(
                    check_id,
                    "Collector stub: access present but check not fully implemented yet.",
                    collector_status="stub",
                )
            elif check_id in handlers:
                try:
                    result = handlers[check_id](profile, access_ok)
                except Exception as exc:  # noqa: BLE001
                    result = tooling_incomplete(
                        check_id,
                        f"Collector error ({type(exc).__name__}); engine incomplete for this check.",
                        error_type=type(exc).__name__,
                    )
            else:
                result = tooling_incomplete(
                    check_id,
                    "No deep handler registered for this check id (engine tooling incomplete).",
                    handler_missing=True,
                    control_ids=check.get("control_ids", []),
                    handlers_import_error=handlers_error,
                )
            write_check(out_dir, result)
            results.append(result)

        # Persist final per-check statuses (product vs tooling taxonomy).
        access["statuses"] = {r.check_id: r.status for r in results}
        (out_dir / "access.json").write_text(json.dumps(access, indent=2) + "\n", encoding="utf-8")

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
    parser.add_argument(
        "--user-decision",
        default=None,
        choices=["retry", "skipped_by_user"],
        help="Record user choice after access prompt (skipped_by_user marks all checks skipped).",
    )
    parser.add_argument(
        "--allow-api-token-reads",
        action="store_true",
        help=(
            "Opt-in: allow child CLIs to inherit API tokens from the user environment "
            "for read-only API calls. Python never reads or echoes token values."
        ),
    )
    parser.add_argument(
        "--trust-repo-local-bin",
        action="store_true",
        help=(
            "Opt-in: resolve wrangler/vercel/firebase/supabase from the audited repo's "
            "node_modules/.bin. Default uses PATH only (never execute untrusted bins)."
        ),
    )
    args = parser.parse_args()
    summary = collect_platform(
        args.platform,
        Path(args.out),
        offline=args.offline,
        inventory_path=args.inventory,
        scan_root=args.root,
        user_decision=args.user_decision,
        allow_api_token_reads=args.allow_api_token_reads,
        trust_repo_local_bin=args.trust_repo_local_bin,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
