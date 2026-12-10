#!/usr/bin/env python3
"""Compare local cached normative sources against remote version hints."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "registry" / "catalog.json"
SOURCES = ROOT / "registry" / "sources"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true", help="Re-fetch stale/missing mirror_ok entries")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    report = []
    stale_ids = []
    for entry in catalog.get("entries", []):
        if entry.get("kind") == "platform":
            continue
        eid = entry["id"]
        source_meta = SOURCES / eid / "source.json"
        status = "missing"
        if source_meta.exists():
            meta = json.loads(source_meta.read_text(encoding="utf-8"))
            if entry.get("redistribution") == "link_only":
                status = "link_only"
            elif meta.get("status") == "failed":
                status = "stale"
                stale_ids.append(eid)
            else:
                status = "current"
        else:
            if entry.get("redistribution") == "link_only":
                status = "link_only"
            else:
                status = "stale"
                stale_ids.append(eid)
        report.append({"id": eid, "update_check": status, "version": entry.get("version")})

    if args.update and stale_ids:
        cmd = [sys.executable, str(ROOT / "scripts" / "fetch_normative_sources.py"), "--only", ",".join(stale_ids)]
        subprocess.check_call(cmd)
        # refresh statuses after update
        return main_after_update(args.json)

    payload = {"results": report, "stale": stale_ids}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"checked={len(report)} stale={len(stale_ids)} link_only={sum(1 for r in report if r['update_check']=='link_only')}")
        for item in report:
            if item["update_check"] == "stale":
                print(f"  STALE {item['id']}")
    return 0 if not stale_ids else 1


def main_after_update(as_json: bool) -> int:
    # re-enter without --update to avoid loops
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    report = []
    stale_ids = []
    for entry in catalog.get("entries", []):
        if entry.get("kind") == "platform":
            continue
        eid = entry["id"]
        source_meta = SOURCES / eid / "source.json"
        if entry.get("redistribution") == "link_only":
            status = "link_only"
        elif source_meta.exists():
            meta = json.loads(source_meta.read_text(encoding="utf-8"))
            status = "current" if meta.get("sha256") or meta.get("redistribution") == "link_only" else "stale"
            if status == "stale":
                stale_ids.append(eid)
        else:
            status = "stale"
            stale_ids.append(eid)
        report.append({"id": eid, "update_check": status})
    payload = {"results": report, "stale": stale_ids, "updated": True}
    print(json.dumps(payload, indent=2) if as_json else f"updated stale remaining={len(stale_ids)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
