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
_ALLOW_API_TOKEN_READS: bool = False
_TRUST_REPO_LOCAL_BIN: bool = False
# When runner is imported as a script (`from base import …`) and handlers as
# `collectors.<platform>`, Python loads two module objects. Mirror keeps flags aligned.
_MIRRORING_CONTEXT: bool = False

# CLIs commonly installed under node_modules/.bin in JS monorepos.
_LOCAL_BIN_NAMES = frozenset({"wrangler", "vercel", "firebase", "supabase"})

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
    # Allowed: pass|fail|gap|not_collected|tooling_incomplete|needs_manual|
    # skipped_by_user|not_applicable|stub.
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


def _apply_mirrored_context(
    *,
    offline: bool,
    inventory_path: Path | None,
    scan_root: Path | None,
    allow_api_token_reads: bool,
    trust_repo_local_bin: bool = False,
) -> None:
    """Apply session flags locally without mirroring (used by sibling sync)."""
    global _OFFLINE, _INVENTORY_PATH, _SCAN_ROOT, _ALLOW_API_TOKEN_READS, _TRUST_REPO_LOCAL_BIN
    _OFFLINE = bool(offline)
    _ALLOW_API_TOKEN_READS = bool(allow_api_token_reads)
    _TRUST_REPO_LOCAL_BIN = bool(trust_repo_local_bin)
    _INVENTORY_PATH = inventory_path
    _SCAN_ROOT = scan_root


def _mirror_context_to_siblings() -> None:
    """Keep flat ``base`` and package ``collectors.base`` session flags identical."""
    global _MIRRORING_CONTEXT
    if _MIRRORING_CONTEXT:
        return
    import sys

    state = {
        "offline": _OFFLINE,
        "inventory_path": _INVENTORY_PATH,
        "scan_root": _SCAN_ROOT,
        "allow_api_token_reads": _ALLOW_API_TOKEN_READS,
        "trust_repo_local_bin": _TRUST_REPO_LOCAL_BIN,
    }
    this = sys.modules.get(__name__)
    _MIRRORING_CONTEXT = True
    try:
        for mod_name in ("base", "collectors.base"):
            mod = sys.modules.get(mod_name)
            if mod is None or mod is this:
                continue
            apply = getattr(mod, "_apply_mirrored_context", None)
            if callable(apply):
                apply(**state)
    finally:
        _MIRRORING_CONTEXT = False


def set_collector_context(
    *,
    offline: bool = False,
    inventory_path: Path | str | None = None,
    scan_root: Path | str | None = None,
    allow_api_token_reads: bool = False,
    trust_repo_local_bin: bool = False,
) -> None:
    """Configure collector session without reading the process environment."""
    inv: Path | None
    if inventory_path is None or inventory_path == "":
        inv = None
    else:
        inv = Path(inventory_path)
    root: Path | None
    if scan_root is None or scan_root == "":
        root = Path.cwd()
    else:
        root = Path(scan_root)
    _apply_mirrored_context(
        offline=bool(offline),
        inventory_path=inv,
        scan_root=root,
        allow_api_token_reads=bool(allow_api_token_reads),
        trust_repo_local_bin=bool(trust_repo_local_bin),
    )
    _mirror_context_to_siblings()


def reset_collector_context() -> None:
    _apply_mirrored_context(
        offline=False,
        inventory_path=None,
        scan_root=None,
        allow_api_token_reads=False,
        trust_repo_local_bin=False,
    )
    _mirror_context_to_siblings()


def collector_offline() -> bool:
    return _OFFLINE


def scan_root() -> Path | None:
    return _SCAN_ROOT


def api_token_reads_allowed() -> bool:
    """True when runner opted into inheriting API tokens for child CLIs (never read in Python)."""
    return _ALLOW_API_TOKEN_READS


def trust_repo_local_bin() -> bool:
    """True only when the user opted into executing audited-repo ``node_modules/.bin``."""
    return _TRUST_REPO_LOCAL_BIN


def resolve_local_bin(name: str) -> str | None:
    """Resolve CLI from PATH; optionally prefer audited-repo ``node_modules/.bin`` when trusted."""
    if _TRUST_REPO_LOCAL_BIN and _SCAN_ROOT is not None:
        cur = _SCAN_ROOT.resolve()
        for _ in range(10):
            candidate = cur / "node_modules" / ".bin" / name
            if candidate.is_file():
                return str(candidate)
            if cur.parent == cur:
                break
            cur = cur.parent
    return shutil.which(name)


def _resolve_cli_parts(parts: list[str], *, allow_npx: bool) -> tuple[list[str], str | None]:
    """Rewrite argv to trusted local bin when possible. Returns (parts, binary_missing_note)."""
    if not parts:
        return parts, "empty_command"
    binary = parts[0]
    if binary == "npx":
        if not allow_npx:
            return parts, "npx_disabled"
        if len(parts) >= 2 and parts[1] in _LOCAL_BIN_NAMES:
            local = resolve_local_bin(parts[1])
            if local:
                return [local, *parts[2:]], None
        return parts, None
    if binary in _LOCAL_BIN_NAMES:
        local = resolve_local_bin(binary)
        if local:
            return [local, *parts[1:]], None
        if allow_npx and shutil.which("npx") is not None:
            return ["npx", binary, *parts[1:]], None
        return parts, f"binary_missing:{binary}"
    if shutil.which(binary) is None and not (binary == "npx" and allow_npx):
        return parts, f"binary_missing:{binary}"
    return parts, None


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
    if parts and parts[0] in {"ssh"}:
        return False, "ssh_probe_skipped_in_default_collector"
    # Probes never download via npx and never execute audited-repo bins unless opted in.
    parts, missing = _resolve_cli_parts(parts, allow_npx=False)
    if missing:
        return False, missing
    binary = Path(parts[0]).name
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
        if binary == "npx":
            note = f"via_npx,{note}"
        elif "node_modules/.bin" in parts[0].replace("\\", "/"):
            note = f"via_local_bin,{note}"
        return ok, note
    except Exception as exc:  # noqa: BLE001
        return False, f"error:{type(exc).__name__}"


def run_cmd(
    args: list[str] | str,
    *,
    timeout: int = 20,
    allow_npx: bool = False,
) -> CmdResult:
    """Run a read-only CLI command; stdout/stderr are redacted."""
    if collector_offline():
        return CmdResult(False, 0, "", "", skipped=True, note="offline_mode")
    parts = shlex.split(args) if isinstance(args, str) else list(args)
    if not parts:
        return CmdResult(False, 127, "", "", binary_missing=True, note="empty_command")
    if parts[0] == "ssh":
        return CmdResult(False, 0, "", "", skipped=True, note="ssh_skipped_by_policy")
    parts, missing = _resolve_cli_parts(parts, allow_npx=allow_npx)
    if missing:
        return CmdResult(False, 127, "", "", binary_missing=True, note=missing)
    try:
        proc = subprocess.run(
            parts,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        note = ""
        if "node_modules/.bin" in parts[0].replace("\\", "/"):
            note = "via_local_bin"
        elif Path(parts[0]).name == "npx":
            note = "via_npx"
        return CmdResult(
            ok=proc.returncode == 0,
            exit_code=proc.returncode,
            stdout=redact(proc.stdout or ""),
            stderr=redact(proc.stderr or ""),
            note=note,
        )
    except subprocess.TimeoutExpired:
        return CmdResult(False, 124, "", "", note="timeout")
    except Exception as exc:  # noqa: BLE001
        return CmdResult(False, 1, "", "", note=f"error:{type(exc).__name__}")


def run_shell_inherited(command: str, *, timeout: int = 30) -> CmdResult:
    """Run a shell one-liner that may expand env tokens in the child — Python never reads them.

    Only use when ``api_token_reads_allowed()`` is True. stdout/stderr are redacted.
    """
    if collector_offline():
        return CmdResult(False, 0, "", "", skipped=True, note="offline_mode")
    if not api_token_reads_allowed():
        return CmdResult(False, 0, "", "", skipped=True, note="api_token_reads_disabled")
    if not command or not command.strip():
        return CmdResult(False, 127, "", "", binary_missing=True, note="empty_command")
    try:
        proc = subprocess.run(
            command,
            shell=True,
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
            note="shell_inherited_env",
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
    try:
        from collectors.platform_ids import platform_json_path
    except ImportError:  # Script-style import of flat ``base``.
        from platform_ids import platform_json_path

    path = platform_json_path(Path(root), platform_id)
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


def not_applicable(check_id: str, summary: str, **evidence: Any) -> CheckResult:
    """Control does not apply to the observed stack (heuristic) — not a product gap."""
    return CheckResult(
        check_id=check_id,
        status="not_applicable",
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
