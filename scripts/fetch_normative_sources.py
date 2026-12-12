#!/usr/bin/env python3
"""Fetch normative sources listed in registry/catalog.json into registry/sources/."""

from __future__ import annotations

import argparse
import hashlib
import json
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "registry" / "catalog.json"
SOURCES = ROOT / "registry" / "sources"
MANIFEST = SOURCES / "manifest.json"

# Avoid MITM issues in some CI sandboxes while still using TLS when available.
CTX = ssl.create_default_context()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_catalog() -> dict:
    return json.loads(CATALOG.read_text(encoding="utf-8"))


def fetch_url(url: str, timeout: int = 30) -> tuple[int, bytes, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "privacy-compliance-engine/0.1"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as resp:
            data = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, data, ctype
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read() if exc.fp else b"", ""
    except Exception as exc:  # noqa: BLE001
        return 0, str(exc).encode("utf-8"), "error"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", help="Comma-separated entry ids")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    only = set(args.only.split(",")) if args.only else None

    catalog = load_catalog()
    SOURCES.mkdir(parents=True, exist_ok=True)
    results = []
    for entry in catalog.get("entries", []):
        eid = entry["id"]
        if only and eid not in only:
            continue
        if entry.get("kind") == "platform":
            continue
        redist = entry.get("redistribution", "link_only")
        url = entry.get("canonical_url") or entry.get("version_check_url")
        record = {
            "id": eid,
            "url": url,
            "redistribution": redist,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "status": "skipped_link_only",
        }
        if redist == "link_only":
            meta_dir = SOURCES / eid
            if not args.dry_run:
                meta_dir.mkdir(parents=True, exist_ok=True)
                (meta_dir / "source.json").write_text(
                    json.dumps(
                        {
                            "id": eid,
                            "canonical_url": url,
                            "redistribution": "link_only",
                            "note": "Text not mirrored due to redistribution constraints.",
                            "fetched_at": record["fetched_at"],
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            record["status"] = "skipped_link_only"
            results.append(record)
            continue

        if args.dry_run:
            record["status"] = "dry_run_mirror_ok"
            results.append(record)
            continue

        status, data, ctype = fetch_url(url)
        out_dir = SOURCES / eid
        out_dir.mkdir(parents=True, exist_ok=True)
        if status and 200 <= status < 300 and data:
            # Store as raw payload; prefer .html/.json by content-type.
            ext = ".bin"
            if "json" in ctype:
                ext = ".json"
            elif "html" in ctype or data[:15].lower().startswith(b"<!doctype") or data[:6].lower().startswith(b"<html"):
                ext = ".html"
            elif data[:1] in (b"{", b"["):
                ext = ".json"
            else:
                ext = ".txt"
            path = out_dir / f"artifact{ext}"
            path.write_bytes(data)
            digest = sha256_bytes(data)
            (out_dir / "source.json").write_text(
                json.dumps(
                    {
                        "id": eid,
                        "canonical_url": url,
                        "status_code": status,
                        "content_type": ctype,
                        "sha256": digest,
                        "path": path.relative_to(ROOT).as_posix(),
                        "fetched_at": record["fetched_at"],
                        "version": entry.get("version"),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            record.update({"status": "ok", "sha256": digest, "status_code": status})
        else:
            (out_dir / "source.json").write_text(
                json.dumps(
                    {
                        "id": eid,
                        "canonical_url": url,
                        "status": "failed",
                        "status_code": status,
                        "error_preview": data[:200].decode("utf-8", errors="replace"),
                        "fetched_at": record["fetched_at"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            record.update({"status": "failed", "status_code": status})
        results.append(record)

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }
    if not args.dry_run:
        MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"count": len(results), "ok": sum(1 for r in results if r["status"] == "ok"), "link_only": sum(1 for r in results if r["status"] == "skipped_link_only"), "failed": sum(1 for r in results if r["status"] == "failed")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
