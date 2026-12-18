#!/usr/bin/env python3
"""Check pending legislative changes listed in registry/sources/legislative-watch.json.

Three entry kinds:
- ``oeil_procedure`` (default): EU Legislative Observatory procedure file —
  "Stage reached in procedure" + key events.
- ``official_list_row``: one row of an official list of instruments (e.g. the
  Cámara de Diputados list of federal regulations) — the publication dates of
  the rows matching ``row_pattern``.
- ``dated_headings``: agency rulemaking page whose milestones are headings such
  as "December 4, 2026 – Public Notice of Rulemaking" (e.g. the CPPA).
- ``manual_check``: official page that refuses automated clients. Never fetched;
  listed as due for a human check against ``last_known_stage``.
- ``deadline``: a dated term already in force (e.g. an adaptation period).
  Never fetched; once ``due_date`` is reached and ``status`` is not
  ``reviewed`` it counts as changed until a human records the review.

Compares with the last known state. Read-only unless --update. A change is a
prompt for a human module pass — never a change of law by itself.

Exit codes: 0 unchanged, 3 changed (stage or key events, or deadline due), 2 fetch/parse error.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.request
from datetime import date, datetime
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
WATCH = ROOT / "registry" / "sources" / "legislative-watch.json"

_STAGE = re.compile(
    r"Stage reached in procedure\s*</th>\s*<td[^>]*>\s*([^<]+?)\s*</td>", re.I | re.S
)
_EVENT = re.compile(
    r"<td[^>]*>\s*(\d{2}/\d{2}/\d{4})\s*</td>\s*<td[^>]*>\s*([^<]+?)\s*</td>", re.S
)
_PUBLISHED = re.compile(r"(?i)final act (signed|published in official journal)|procedure completed")


_KEY_EVENTS_SECTION = re.compile(r">\s*Key events\s*</h2>(.*?)(?:>\s*Technical information\s*</h2>|$)", re.I | re.S)


def parse_procedure_page(page: str) -> dict[str, Any]:
    stage_match = _STAGE.search(page)
    stage = html.unescape(stage_match.group(1)).strip() if stage_match else None
    section = _KEY_EVENTS_SECTION.search(page)
    events: list[str] = []
    for day, label in _EVENT.findall(section.group(1) if section else ""):
        entry = f"{day} {html.unescape(label).strip()}"
        if entry not in events:
            events.append(entry)
    final = bool(_PUBLISHED.search(stage or "")) or any(_PUBLISHED.search(e) for e in events)
    return {"stage": stage, "key_events": events, "final_act": final}


_TAG = re.compile(r"<[^>]+>")
_DATE = re.compile(r"\b(\d{2}/\d{2}/\d{4})\b")


def parse_official_list_row(page: str, row_pattern: str, baseline: str | None = None) -> dict[str, Any]:
    """Publication dates of the list rows whose text matches ``row_pattern``.

    ``stage`` is ``DOF <latest date>``; ``final_act`` is True when a matching row
    carries a date other than ``baseline`` (a new or reformed instrument).
    """
    pattern = re.compile(row_pattern, re.I)
    rows = re.split(r"(?i)</tr\s*>", page) if re.search(r"(?i)<tr[\s>]", page) else page.splitlines()
    dates: list[str] = []
    for row in rows:
        text = re.sub(r"\s+", " ", html.unescape(_TAG.sub(" ", row)))
        if not pattern.search(text):
            continue
        for day in _DATE.findall(text):
            if day not in dates:
                dates.append(day)
    if not dates:
        return {"stage": None, "key_events": [], "final_act": False}

    def _key(d: str) -> tuple[int, int, int]:
        dd, mm, yyyy = d.split("/")
        return int(yyyy), int(mm), int(dd)

    ordered = sorted(dates, key=_key)
    return {
        "stage": f"DOF {ordered[-1]}",
        "key_events": [f"{d} DOF" for d in ordered],
        "final_act": bool(baseline) and any(d != baseline for d in ordered),
    }


_DATED_HEADING = re.compile(
    r"<h[23][^>]*>\s*([A-Z][a-z]+ \d{1,2}, \d{4})\s*(?:&ndash;|&#8211;|–|-)\s*(.+?)\s*</h[23]>", re.S
)
_ADOPTED = re.compile(r"(?i)notice of approval|final (regulations|text)|adopted|effective date")


def parse_dated_headings(page: str) -> dict[str, Any]:
    """Milestones from "<Month D, YYYY> – <label>" headings; ``stage`` is the latest one."""
    dated: list[tuple[datetime, str]] = []
    for day, label in _DATED_HEADING.findall(page):
        text = re.sub(r"\s+", " ", html.unescape(_TAG.sub(" ", label))).strip()
        entry = f"{day} {text}"
        if all(entry != e for _, e in dated):
            dated.append((datetime.strptime(day, "%B %d, %Y"), entry))
    if not dated:
        return {"stage": None, "key_events": [], "final_act": False}
    ordered = [e for _, e in sorted(dated, key=lambda item: item[0])]
    return {
        "stage": ordered[-1],
        "key_events": ordered,
        "final_act": any(_ADOPTED.search(e) for e in ordered),
    }


def parse_entry(entry: dict[str, Any], page: str) -> dict[str, Any]:
    if entry.get("kind") == "official_list_row":
        return parse_official_list_row(page, entry["row_pattern"], entry.get("baseline_dof"))
    if entry.get("kind") == "dated_headings":
        return parse_dated_headings(page)
    return parse_procedure_page(page)


def fetch(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "privacy-compliance-engine legislative-watch"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs from registry
        return resp.read().decode("utf-8", errors="ignore")


def compare(entry: dict[str, Any], parsed: dict[str, Any]) -> dict[str, Any]:
    known = list(entry.get("last_known_key_events") or [])
    new_events = [e for e in parsed["key_events"] if e not in known]
    stage_changed = parsed["stage"] != entry.get("last_known_stage")
    return {
        "id": entry["id"],
        "procedure": entry["procedure"],
        "stage": parsed["stage"],
        "previous_stage": entry.get("last_known_stage"),
        "stage_changed": stage_changed,
        "new_key_events": new_events,
        "final_act": parsed["final_act"],
        "changed": stage_changed or bool(new_events),
        "action_on_change": entry.get("action_on_change"),
    }


def manual_item(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": entry["id"],
        "procedure": entry["procedure"],
        "watch_url": entry["watch_url"],
        "last_known_stage": entry.get("last_known_stage"),
        "last_checked": entry.get("last_checked"),
        "action_on_change": entry.get("action_on_change"),
    }


def deadline_item(entry: dict[str, Any], today: date) -> dict[str, Any]:
    due = date.fromisoformat(entry["due_date"])
    reviewed = entry.get("status") == "reviewed"
    return {
        "id": entry["id"],
        "procedure": entry["procedure"],
        "due_date": entry["due_date"],
        "status": entry.get("status", "open"),
        "days_left": (due - today).days,
        "due": today >= due and not reviewed,
        "action_on_change": entry.get("action_on_change"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="Write the observed state back to the watch file")
    parser.add_argument("--json", action="store_true", help="Print results as JSON")
    parser.add_argument("--today", type=date.fromisoformat, default=None, help="Override today's date (ISO)")
    args = parser.parse_args(argv)
    today = args.today or date.today()

    data = json.loads(WATCH.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    errors: list[str] = []
    manual: list[dict[str, Any]] = []
    deadlines: list[dict[str, Any]] = []
    for entry in data.get("procedures") or []:
        if entry.get("kind") == "manual_check":
            manual.append(manual_item(entry))
            continue
        if entry.get("kind") == "deadline":
            deadlines.append(deadline_item(entry, today))
            continue
        try:
            parsed = parse_entry(entry, fetch(entry["watch_url"]))
        except Exception as exc:  # noqa: BLE001 - report and continue with other procedures
            errors.append(f"{entry['id']}: {type(exc).__name__}: {exc}")
            continue
        if not parsed["stage"]:
            errors.append(f"{entry['id']}: stage not found (page layout changed?)")
            continue
        result = compare(entry, parsed)
        results.append(result)
        if args.update:
            entry["last_checked"] = date.today().isoformat()
            entry["last_known_stage"] = parsed["stage"]
            entry["last_known_key_events"] = parsed["key_events"]

    if args.update and results:
        WATCH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(
            json.dumps(
                {"results": results, "manual": manual, "deadlines": deadlines, "errors": errors},
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        for r in results:
            flag = "CHANGED" if r["changed"] else "unchanged"
            print(f"[{flag}] {r['procedure']} stage={r['stage']!r} (was {r['previous_stage']!r})")
            for event in r["new_key_events"]:
                print(f"    new event: {event}")
            if r["final_act"]:
                print("    final act detected: open a module pass once the official text is available")
        for m in manual:
            print(f"[manual] {m['procedure']} last_known={m['last_known_stage']!r} checked={m['last_checked']} -> {m['watch_url']}")
        for d in deadlines:
            flag = "DUE" if d["due"] else d["status"]
            print(f"[deadline {flag}] {d['procedure']} due={d['due_date']} days_left={d['days_left']}")
            if d["due"]:
                print(f"    {d['action_on_change']}")
        for err in errors:
            print(f"[error] {err}", file=sys.stderr)

    if errors and not results and not manual and not deadlines:
        return 2
    if any(r["changed"] for r in results) or any(d["due"] for d in deadlines):
        return 3
    return 2 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
