#!/usr/bin/env python3
"""Heuristic platform candidates from repo signals + registry access_options.

Optional ``--probe`` runs each candidate's CLI probe (read-only) and reports
access_ok / access_missing / tooling_missing without reading secret values.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()

# Tuple shape: (platform_id, relative path or glob-ish file name, weight).
SIGNAL_FILES: list[tuple[str, str]] = [
    ("cloudflare", "wrangler.toml"),
    ("cloudflare", "wrangler.json"),
    ("cloudflare", "wrangler.jsonc"),
    ("vercel", "vercel.json"),
    ("netlify", "netlify.toml"),
    ("firebase", "firebase.json"),
    ("supabase", "supabase/config.toml"),
    ("fly", "fly.toml"),
    ("render", "render.yaml"),
    ("render", "render.yml"),
    ("railway", "railway.json"),
    ("railway", "railway.toml"),
    ("digitalocean", ".do/app.yaml"),
    ("digitalocean", "app.yaml"),
]

SIGNAL_DEP_NEEDLES: list[tuple[str, str]] = [
    ("cloudflare", "wrangler"),
    ("cloudflare", "@cloudflare/"),
    ("vercel", "vercel"),
    ("vercel", "@vercel/"),
    ("netlify", "netlify"),
    ("firebase", "firebase"),
    ("supabase", "@supabase/"),
    ("aws", "aws-sdk"),
    ("aws", "@aws-sdk/"),
    ("aws", "boto3"),
    ("azure", "@azure/"),
    ("azure", "azure-identity"),
    ("gcp", "@google-cloud/"),
    ("gcp", "google-cloud"),
    ("digitalocean", "doctl"),
]


def _load_platforms() -> dict[str, dict[str, Any]]:
    platforms_dir = ROOT / "registry" / "platforms"
    out: dict[str, dict[str, Any]] = {}
    if not platforms_dir.is_dir():
        return out
    for path in platforms_dir.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        pid = data.get("id") or path.stem
        out[str(pid)] = data
    return out


def _file_exists(root: Path, rel: str) -> bool:
    return (root / rel).is_file()


def _scan_dep_files(root: Path) -> str:
    blobs: list[str] = []
    for name in (
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "requirements.txt",
        "pyproject.toml",
        "Pipfile",
        "go.mod",
        "Cargo.toml",
        "composer.json",
        "Gemfile",
    ):
        path = root / name
        if path.is_file():
            try:
                blobs.append(path.read_text(encoding="utf-8", errors="ignore")[:200_000])
            except OSError:
                continue
    # Also probe one level of nested package.json (common monorepo layout).
    for path in list(root.glob("*/package.json"))[:20]:
        try:
            blobs.append(path.read_text(encoding="utf-8", errors="ignore")[:80_000])
        except OSError:
            continue
    return "\n".join(blobs).lower()


def suggest(root: Path) -> dict[str, Any]:
    root = root.resolve()
    platforms = _load_platforms()
    scores: dict[str, dict[str, Any]] = {}

    def bump(pid: str, reason: str, weight: int = 1) -> None:
        entry = scores.setdefault(
            pid,
            {"mapped_id": pid, "score": 0, "reasons": [], "confidence": "low"},
        )
        entry["score"] += weight
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)

    for pid, rel in SIGNAL_FILES:
        if _file_exists(root, rel):
            bump(pid, f"file:{rel}", 3)

    dep_blob = _scan_dep_files(root)
    if dep_blob:
        for pid, needle in SIGNAL_DEP_NEEDLES:
            if needle.lower() in dep_blob:
                bump(pid, f"dep:{needle}", 2)

    candidates: list[dict[str, Any]] = []
    for pid, meta in sorted(scores.items(), key=lambda kv: (-kv[1]["score"], kv[0])):
        score = meta["score"]
        confidence = "high" if score >= 3 else "medium" if score >= 2 else "low"
        plat = platforms.get(pid) or {}
        access = plat.get("access_profile") or {}
        candidates.append(
            {
                "mapped_id": pid,
                "display_name": plat.get("display_name") or pid,
                "score": score,
                "confidence": confidence,
                "reasons": meta["reasons"],
                "probe": access.get("probe"),
                "readonly_recommended": bool(access.get("readonly_recommended", True)),
                "access_options": access.get("access_options") or [],
                "user_setup_hint_en": access.get("user_setup_hint_en"),
                "user_setup_hint_es": access.get("user_setup_hint_es"),
            }
        )

    return {
        "root": str(root),
        "engine_root": str(ROOT),
        "candidates": candidates,
        "note": (
            "Heuristic only. Unmapped vendors still follow access-prep "
            "(search MCP/plugin/CLI). Registry is a shortcut, not a gate."
        ),
    }


def _run_probes(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach probe results using collectors.base.probe_command when available."""
    collectors_dir = ROOT / "collectors"
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if str(collectors_dir) not in sys.path:
        sys.path.insert(0, str(collectors_dir))
    try:
        from collectors.base import probe_command, set_collector_context, reset_collector_context
    except ImportError:
        from base import probe_command, set_collector_context, reset_collector_context  # type: ignore

    set_collector_context(scan_root=payload.get("root"))
    try:
        for cand in payload.get("candidates") or []:
            probe = cand.get("probe") or ""
            if not probe or probe.startswith("ssh "):
                cand["probe_status"] = "tooling_missing"
                cand["probe_note"] = "probe_skipped_or_unsupported"
                continue
            ok, note = probe_command(probe)
            cand["probe_status"] = "access_ok" if ok else "access_missing"
            cand["probe_note"] = note
    finally:
        reset_collector_context()
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="Audited repository root")
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Run CLI probes for candidates (read-only; no secret values).",
    )
    parser.add_argument("--output", default=None, help="Optional JSON output path")
    args = parser.parse_args()
    root = Path(args.root)
    if not root.is_dir():
        print(json.dumps({"error": "root_not_directory", "root": str(root)}), file=sys.stderr)
        return 2
    payload = suggest(root)
    if args.probe:
        payload = _run_probes(payload)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
