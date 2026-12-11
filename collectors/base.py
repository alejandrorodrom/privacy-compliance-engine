"""Base helpers for read-only platform collectors.

Policy: never read secret *values* or the collector process environment.
Env/secret *usage* (names, exposure patterns) is auditable and expected.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

Handler = Callable[[dict[str, Any], bool], "CheckResult"]

# Session flags set explicitly by runner/tests — never sourced from the process environment.
_OFFLINE: bool = False
_INVENTORY_PATH: Path | None = None
_SCAN_ROOT: Path | None = None

# Redact common secret shapes from any captured CLI text before persistence.
_REDACT_PATTERNS = [
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*\S+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
    re.compile(r"(?i)([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})"),
]


@dataclass
class CheckResult:
    check_id: str
    # pass|fail|gap|not_collected|tooling_incomplete|needs_manual|skipped_by_user|stub
    status: str
    summary: str
    evidence: dict[str, Any]


@dataclass
class CmdResult:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    binary_missing: bool = False
    skipped: bool = False
    note: str = ""


def set_collector_context(
    *,
    offline: bool = False,
    inventory_path: Path | str | None = None,
    scan_root: Path | str | None = None,
) -> None:
    """Configure collector session without reading the process environment."""
    global _OFFLINE, _INVENTORY_PATH, _SCAN_ROOT
    _OFFLINE = bool(offline)
    if inventory_path is None or inventory_path == "":
        _INVENTORY_PATH = None
    else:
        _INVENTORY_PATH = Path(inventory_path)
    if scan_root is None or scan_root == "":
        _SCAN_ROOT = Path.cwd()
    else:
        _SCAN_ROOT = Path(scan_root)


def reset_collector_context() -> None:
    global _OFFLINE, _INVENTORY_PATH, _SCAN_ROOT
    _OFFLINE = False
    _INVENTORY_PATH = None
    _SCAN_ROOT = None


def collector_offline() -> bool:
    return _OFFLINE


def scan_root() -> Path | None:
    return _SCAN_ROOT


def redact(text: str) -> str:
    if not text:
        return ""
    out = text
    for pat in _REDACT_PATTERNS:
        if pat.pattern.startswith("(?i)([a-zA-Z0-9._%+-]+)@"):
            out = pat.sub(r"r***@\2", out)
        elif "Bearer" in pat.pattern:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    if len(out) > 4000:
        out = out[:4000] + "…[truncated]"
    return out


def probe_command(command: str) -> tuple[bool, str]:
    """Run a probe command; never print secrets. Returns (ok, sanitized_note)."""
    if not command:
        return False, "no_probe_configured"
    if collector_offline():
        return False, "offline_mode"
    parts = shlex.split(command)
    binary = parts[0]
    if binary in {"ssh"}:
        return False, "ssh_probe_skipped_in_default_collector"
    # Prefer local wrangler; if missing, fall back to `npx wrangler …`.
    if binary == "wrangler" and shutil.which("wrangler") is None:
        if shutil.which("npx") is None:
            return False, "binary_missing:wrangler"
        parts = ["npx", "wrangler", *parts[1:]]
        binary = "npx"
    elif binary == "npx":
        if shutil.which("wrangler") is not None:
            parts = ["wrangler", *parts[2:]] if len(parts) >= 2 and parts[1] == "wrangler" else parts
            binary = parts[0]
        elif shutil.which("npx") is None:
            return False, "binary_missing:wrangler"
    if shutil.which(binary) is None:
        return False, f"binary_missing:{binary}"
    try:
        # Inherit the process environment implicitly — do not read or copy it in Python.
        proc = subprocess.run(
            parts,
            capture_output=True,
            text=True,
            timeout=45 if binary == "npx" else 12,
            check=False,
        )
        ok = proc.returncode == 0
        if binary == "gcloud" and proc.returncode == 0:
            ok = bool((proc.stdout or "").strip())
        note = f"exit:{proc.returncode}"
        if parts[0] == "npx":
            note = f"via_npx,{note}"
        return ok, note
    except Exception as exc:  # noqa: BLE001
        return False, f"error:{type(exc).__name__}"


def run_cmd(
    args: list[str] | str,
    *,
    timeout: int = 20,
    allow_npx: bool = True,
) -> CmdResult:
    """Run a read-only CLI command; stdout/stderr are redacted."""
    if collector_offline():
        return CmdResult(False, 0, "", "", skipped=True, note="offline_mode")
    parts = shlex.split(args) if isinstance(args, str) else list(args)
    if not parts:
        return CmdResult(False, 127, "", "", binary_missing=True, note="empty_command")
    binary = parts[0]
    if binary == "ssh":
        return CmdResult(False, 0, "", "", skipped=True, note="ssh_skipped_by_policy")
    if binary == "npx":
        if shutil.which("wrangler") is not None and len(parts) >= 2 and parts[1] == "wrangler":
            parts = ["wrangler", *parts[2:]]
            binary = "wrangler"
        elif not allow_npx:
            return CmdResult(False, 127, "", "", binary_missing=True, note="binary_missing:wrangler")
    if shutil.which(binary) is None and not (binary == "npx" and allow_npx):
        return CmdResult(False, 127, "", "", binary_missing=True, note=f"binary_missing:{binary}")
    try:
        proc = subprocess.run(
            parts,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CmdResult(
            ok=proc.returncode == 0,
            exit_code=proc.returncode,
            stdout=redact(proc.stdout or ""),
            stderr=redact(proc.stderr or ""),
        )
    except subprocess.TimeoutExpired:
        return CmdResult(False, 124, "", "", note="timeout")
    except Exception as exc:  # noqa: BLE001
        return CmdResult(False, 1, "", "", note=f"error:{type(exc).__name__}")


def parse_json(text: str) -> Any | None:
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for opener, closer in (("[", "]"), ("{", "}")):
            start = text.find(opener)
            end = text.rfind(closer)
            if start >= 0 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except json.JSONDecodeError:
                    continue
        return None


def load_platform(root: Path, platform_id: str) -> dict:
    path = root / "registry" / "platforms" / f"{platform_id}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def write_check(run_platform_dir: Path, result: CheckResult) -> None:
    run_platform_dir.mkdir(parents=True, exist_ok=True)
    checks = run_platform_dir / "checks"
    checks.mkdir(exist_ok=True)
    path = checks / f"{result.check_id}.json"
    path.write_text(json.dumps(asdict(result), indent=2) + "\n", encoding="utf-8")


def not_collected(check_id: str, reason: str, **extra: Any) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status="not_collected",
        summary=reason,
        evidence={"access_available": False, **extra},
    )


def gap(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    return CheckResult(check_id=check_id, status="gap", summary=summary, evidence=evidence)


def passed(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    return CheckResult(check_id=check_id, status="pass", summary=summary, evidence=evidence)


def failed(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    return CheckResult(check_id=check_id, status="fail", summary=summary, evidence=evidence)


def tooling_incomplete(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    """Engine/collector limitation — not a product compliance gap."""
    return CheckResult(
        check_id=check_id,
        status="tooling_incomplete",
        summary=summary,
        evidence=evidence,
    )


def needs_manual(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    """Handler present but requires human/dashboard follow-up."""
    return CheckResult(
        check_id=check_id,
        status="needs_manual",
        summary=summary,
        evidence=evidence,
    )


def skipped_by_user(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status="skipped_by_user",
        summary=summary,
        evidence=evidence,
    )


def _signal_active(value: Any) -> bool:
    """Only explicit booleans drive warn/fail. Counts belong in ``info``."""
    return value is True


def evaluate_flags(
    check_id: str,
    *,
    ok_signals: dict[str, Any],
    warn_signals: dict[str, Any] | None = None,
    fail_signals: dict[str, Any] | None = None,
    info: dict[str, Any] | None = None,
    summary_pass: str,
    summary_gap: str,
    summary_fail: str | None = None,
) -> CheckResult:
    """Derive pass/gap/fail from signal maps (metadata only)."""
    fail_signals = fail_signals or {}
    warn_signals = warn_signals or {}
    info = info or {}
    hard_fails = {k: v for k, v in fail_signals.items() if _signal_active(v)}
    evidence_base = {
        "ok_signals": ok_signals,
        "warn_signals": {k: v for k, v in warn_signals.items() if _signal_active(v)},
        "fail_signals": hard_fails,
        "info": info,
    }
    if hard_fails:
        return failed(
            check_id,
            summary_fail or f"High-risk signals: {', '.join(hard_fails)}",
            **evidence_base,
        )
    warnings = evidence_base["warn_signals"]
    ok_active = any(bool(v) for v in ok_signals.values())
    if warnings or not ok_active:
        return gap(check_id, summary_gap, **evidence_base)
    return passed(check_id, summary_pass, **evidence_base)


def count_items(data: Any) -> int:
    if data is None:
        return 0
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for key in ("items", "Items", "results", "value", "accounts", "zones", "buckets"):
            if isinstance(data.get(key), list):
                return len(data[key])
        return len(data)
    return 0


def load_inventory_file() -> dict[str, Any] | None:
    """Load VPS inventory from an explicit path set via runner ``--inventory`` (not env)."""
    path = _INVENTORY_PATH
    if path is None:
        return None
    if not path.is_file():
        return {"_error": "inventory_path_missing", "path": str(path)}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"_error": type(exc).__name__}
    if not isinstance(data, dict):
        return {"_error": "inventory_not_object"}
    cleaned = {
        k: v for k, v in data.items() if not re.search(r"(?i)secret|token|password|private|env", k)
    }
    return cleaned
