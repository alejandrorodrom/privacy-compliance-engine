#!/usr/bin/env python3
"""Rebuild the published, sanitized sample audit run under audit-runs/example-sanitized/.

Reproducible from tests/fixtures/sample_repo via the same pipeline as
``write_audit_artifact.py demo``. Safe to commit: synthetic identifiers only.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from engine_paths import resolve_engine_root  # noqa: E402
from write_audit_artifact import run_demo  # noqa: E402

ROOT = resolve_engine_root()
DEFAULT_OUT = ROOT / "audit-runs" / "example-sanitized"
STABLE_RUN_ID = "example-sanitized"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=str(DEFAULT_OUT),
        help=f"Output run directory (default: {DEFAULT_OUT})",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Delete the output directory before rebuilding.",
    )
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    if args.clean and out.exists():
        shutil.rmtree(out)
    run_dir = run_demo(out=out, run_id=STABLE_RUN_ID)
    readme = out.parent / "README.md"
    if not readme.is_file() or "example-sanitized" not in readme.read_text(encoding="utf-8"):
        # Keep README authoring in-repo; do not overwrite a richer file blindly.
        pass
    print(run_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
