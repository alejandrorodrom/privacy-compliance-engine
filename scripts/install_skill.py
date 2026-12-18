#!/usr/bin/env python3
"""Install the portable skill/plugin (+ runtime) for agent platforms.

Happy paths:
  python3 scripts/install_skill.py
  python3 scripts/install_skill.py --agent cursor
  python3 scripts/install_skill.py --agent gemini
  python3 scripts/install_skill.py --agent opencode
  python3 scripts/install_skill.py --agent antigravity
  python3 scripts/install_skill.py --agent all --update

For Cursor (user scope), the CLI installs a **local plugin** under
~/.cursor/plugins/local/ — same shape as Customize → Plugins → From GitHub
Repository. Antigravity gets ~/.gemini/config/plugins/. Other agents get a
user-level skill + engine/ runtime bundle.

Default is --scope user so auditing an external repo does not copy tooling
into the product under review. Use --scope project only for this engine
monorepo or an explicit local skill checkout.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_SRC = ROOT / "skills" / "global-privacy-compliance-auditor"
SKILL_NAME = "global-privacy-compliance-auditor"
VERSION = "1.1.0"
REPO_SLUG = "alejandrorodrom/privacy-compliance-engine"
REPO_URL = f"https://github.com/{REPO_SLUG}"

AGENT_CHOICES = (
    "cursor",
    "vscode-copilot",
    "claude-code",
    "codex",
    "windsurf",
    "gemini",
    "opencode",
    "antigravity",
    "all",
)

MENU = (
    ("1", "cursor", "Cursor"),
    ("2", "vscode-copilot", "VS Code / GitHub Copilot"),
    ("3", "claude-code", "Claude Code"),
    ("4", "codex", "Codex / ChatGPT"),
    ("5", "windsurf", "Devin / Windsurf"),
    ("6", "gemini", "Gemini CLI"),
    ("7", "opencode", "OpenCode"),
    ("8", "antigravity", "Antigravity (App / CLI)"),
    ("9", "all", "All of the above (user-level)"),
)


@dataclass(frozen=True)
class AgentSkillLayout:
    project_dirs: tuple[str, ...]
    user_dirs: tuple[Path, ...]
    gitignore: tuple[str, ...]
    docs: str
    native_hint: str
    # Full plugin install paths (user scope). When set, CLI creates a plugin
    # bundle there (parity with native "From GitHub Repository") and MCP is
    # embedded in that plugin — never also merged into user mcp.json.
    plugin_user_paths: tuple[Path, ...] = ()
    # MCP manifests copied into the local plugin root. Never ship Claude's
    # .mcp.json (${CLAUDE_PLUGIN_ROOT}) into non-Claude plugin dirs — wrong
    # expansion / auto-discovery can displace the pinned mcp.json.
    plugin_mcp_manifests: tuple[str, ...] = ("mcp.json",)
    # Extra user MCP paths to scrub when this agent embeds plugin MCP
    # (shared hosts, e.g. Gemini CLI file vs Antigravity plugin).
    mcp_heal_extra_paths: tuple[Path, ...] = ()


AGENT_LAYOUTS: dict[str, AgentSkillLayout] = {
    "cursor": AgentSkillLayout(
        project_dirs=(".agents/skills", ".cursor/skills"),
        # Skill dirs kept as secondary discovery; primary is local plugin.
        user_dirs=(
            Path.home() / ".agents" / "skills",
            Path.home() / ".cursor" / "skills",
        ),
        plugin_user_paths=(
            Path.home() / ".cursor" / "plugins" / "local" / SKILL_NAME,
        ),
        # Never ship .mcp.json into Cursor plugins — CLAUDE_PLUGIN_ROOT is not
        # expanded there and can displace the pinned mcp.json on discovery.
        plugin_mcp_manifests=("mcp.json",),
        gitignore=(".agents/", ".cursor/skills/"),
        docs="https://cursor.com/docs/plugins",
        native_hint=(
            "Cursor: CLI installs a local plugin at ~/.cursor/plugins/local/"
            f"{SKILL_NAME}/ (same idea as Customize → Plugins → From GitHub "
            f"Repository → {REPO_SLUG}). Reload Window if it does not appear. "
            "Then open any app repo and ask for the privacy audit."
        ),
    ),
    "vscode-copilot": AgentSkillLayout(
        project_dirs=(".github/skills",),
        user_dirs=(
            Path.home() / ".copilot" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        gitignore=(".github/skills/",),
        docs="https://code.visualstudio.com/docs/agents/reference/agent-skills-reference",
        native_hint=(
            "VS Code Copilot (optional native): Command Palette → "
            f"'Chat: Install Plugin from Source' → paste {REPO_URL} "
            f"(or Add Marketplace → {REPO_SLUG})."
        ),
    ),
    "claude-code": AgentSkillLayout(
        project_dirs=(".claude/skills",),
        user_dirs=(Path.home() / ".claude" / "skills",),
        gitignore=(".claude/skills/",),
        docs="https://code.claude.com/docs/en/skills",
        native_hint=(
            "Claude Code (optional native):\n"
            f"  /plugin install {REPO_SLUG}\n"
            f"  # or: claude plugin marketplace add {REPO_SLUG}\n"
            "  # then: claude plugin install "
            "global-privacy-compliance-auditor@privacy-compliance-engine"
        ),
    ),
    "codex": AgentSkillLayout(
        project_dirs=(".agents/skills", ".codex/skills"),
        user_dirs=(
            Path.home() / ".agents" / "skills",
            Path.home() / ".codex" / "skills",
        ),
        gitignore=(".agents/", ".codex/skills/"),
        docs="https://learn.chatgpt.com/docs/build-skills",
        native_hint=(
            "Codex (optional native):\n"
            f"  codex plugin marketplace add {REPO_SLUG}\n"
            "  codex plugin add "
            "global-privacy-compliance-auditor@privacy-compliance-engine"
        ),
    ),
    "windsurf": AgentSkillLayout(
        project_dirs=(".devin/skills", ".agents/skills", ".windsurf/skills"),
        user_dirs=(
            Path.home() / ".config" / "devin" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        gitignore=(".devin/", ".windsurf/", ".agents/"),
        docs="https://docs.windsurf.com/windsurf/cascade/skills",
        native_hint=(
            "Devin / Windsurf (optional native): Customize → Plugins → "
            f"Add plugin → From repository → {REPO_SLUG}"
        ),
    ),
    "gemini": AgentSkillLayout(
        project_dirs=(".gemini/skills", ".agents/skills"),
        user_dirs=(
            Path.home() / ".gemini" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        gitignore=(".gemini/skills/", ".agents/"),
        docs="https://geminicli.com/docs/cli/using-agent-skills/",
        native_hint=(
            "Gemini CLI (optional native — skill only, no engine runtime):\n"
            f"  gemini skills install {REPO_URL} "
            "--path skills/global-privacy-compliance-auditor\n"
            "Prefer this installer so registry/collectors/mcp ship under engine/."
        ),
    ),
    "opencode": AgentSkillLayout(
        project_dirs=(".opencode/skills", ".agents/skills"),
        user_dirs=(
            Path.home() / ".config" / "opencode" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        gitignore=(".opencode/", ".agents/"),
        docs="https://opencode.ai/docs/skills/",
        native_hint=(
            "OpenCode: skills live under ~/.config/opencode/skills/ "
            f"(and .opencode/skills/ for project scope). Reload / new session "
            f"after install, then ask for the privacy audit."
        ),
    ),
    "antigravity": AgentSkillLayout(
        project_dirs=(".agents/skills",),
        user_dirs=(
            # Shared App + CLI personal skills (recommended).
            Path.home() / ".gemini" / "config" / "skills",
            # CLI-only discovery paths (harmless extras for App).
            Path.home() / ".gemini" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        plugin_user_paths=(
            Path.home() / ".gemini" / "config" / "plugins" / SKILL_NAME,
        ),
        plugin_mcp_manifests=("mcp.json",),
        # Gemini CLI shares the ~/.gemini tree; scrub both so --agent all
        # cannot leave a second privacy-compliance next to the plugin MCP.
        mcp_heal_extra_paths=(Path.home() / ".gemini" / "mcp.json",),
        gitignore=(".agents/",),
        docs="https://antigravity.google/docs/skills.md",
        native_hint=(
            "Antigravity (optional native):\n"
            f"  agy plugin install {REPO_URL}\n"
            "  # or local checkout: agy plugin install ./privacy-compliance-engine\n"
            "CLI also installs a local plugin under ~/.gemini/config/plugins/ "
            f"and mirrors skills under ~/.gemini/config/skills/."
        ),
    ),
}

PROJECT_SCOPE_WARNING = """\
WARNING: --scope project copies the skill into the project tree.
Do NOT use this on a repository you only intend to audit (read-only target).
Happy path: --scope user (default), then open any repo and ask for the audit.
Skill + runtime live in the agent environment; audit artifacts go under the
target repo at privacy-audit/run-<id>/.
"""

ESSENTIAL_SCRIPTS = (
    "write_audit_artifact.py",
    "engine_paths.py",
    "evaluate_obligations.py",
    "inspection_runtime.py",
    "suggest_platforms.py",
)


def engine_script_names() -> tuple[str, ...]:
    """Essential scripts plus every executable-check detector lib the runtime may import."""
    libs = sorted(p.name for p in (ROOT / "scripts").glob("*_inspection_fixture_lib.py"))
    return ESSENTIAL_SCRIPTS + tuple(libs)

# Files copied into every install's mcp-server/ (dist built when Node is available).
MCP_SERVER_FILES = (
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "run.mjs",
)

# Absolute-path MCP entry written for agents that do not expand plugin vars.
MCP_SERVER_NAME = "privacy-compliance"

# User-level MCP config paths. Agents with plugin_user_paths use these only
# to *heal* (remove) stale dual registrations — never to merge.
USER_MCP_CONFIG_PATHS: dict[str, tuple[Path, ...]] = {
    "cursor": (Path.home() / ".cursor" / "mcp.json",),
    "claude-code": (
        Path.home() / ".claude" / "mcp.json",
        Path.home() / ".mcp.json",
    ),
    "vscode-copilot": (
        Path.home() / ".copilot" / "mcp.json",
        Path.home() / ".vscode" / "mcp.json",
    ),
    "codex": (Path.home() / ".codex" / "mcp.json",),
    "windsurf": (
        Path.home() / ".config" / "devin" / "mcp_config.json",
        Path.home() / ".codeium" / "windsurf" / "mcp_config.json",
    ),
    "gemini": (Path.home() / ".gemini" / "mcp.json",),
    "opencode": (Path.home() / ".config" / "opencode" / "mcp.json",),
    "antigravity": (Path.home() / ".gemini" / "config" / "mcp_config.json",),
}


def _layout_embeds_plugin_mcp(layout: AgentSkillLayout) -> bool:
    """True when user-scope install ships MCP inside a local plugin bundle."""
    return bool(layout.plugin_user_paths)


def _plugin_mcp_root_if_present(layout: AgentSkillLayout) -> Path | None:
    """Return first plugin root that already embeds privacy-compliance MCP."""
    for root in layout.plugin_user_paths:
        if (root / "mcp.json").is_file() or (root / "mcp-server" / "run.mjs").is_file():
            return root
    return None


def _assert_mcp_layout_invariants() -> None:
    """Fail fast if a layout would reintroduce dual MCP registration."""
    for agent, layout in AGENT_LAYOUTS.items():
        if not layout.plugin_user_paths:
            if layout.plugin_mcp_manifests != ("mcp.json",) and layout.plugin_mcp_manifests != ():
                # Non-plugin agents ignore manifests; keep default harmless.
                pass
            continue
        if not layout.plugin_mcp_manifests:
            raise SystemExit(
                f"MCP invariant: agent {agent!r} has plugin_user_paths but "
                "empty plugin_mcp_manifests"
            )
        if ".mcp.json" in layout.plugin_mcp_manifests:
            raise SystemExit(
                f"MCP invariant: agent {agent!r} must not ship .mcp.json into "
                "a local plugin (CLAUDE_PLUGIN_ROOT breaks non-Claude hosts). "
                "Repo-root .mcp.json remains for native Claude installs only."
            )


def _ensure_gitignore(project_root: Path, entries: tuple[str, ...]) -> None:
    gitignore = project_root / ".gitignore"
    existing = gitignore.read_text(encoding="utf-8") if gitignore.is_file() else ""
    lines = {ln.strip() for ln in existing.splitlines()}
    still_missing = [
        e for e in entries if e not in lines and e.rstrip("/") not in lines
    ]
    if not still_missing:
        print(f"gitignore ok: {gitignore if gitignore.is_file() else '(none yet)'}")
        return
    block_lines = [
        "# privacy-compliance-engine skill install (do not commit into audit targets)",
        *still_missing,
        "",
    ]
    if gitignore.is_file():
        with gitignore.open("a", encoding="utf-8") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write("\n".join(block_lines))
    else:
        gitignore.write_text("\n".join(block_lines), encoding="utf-8")
    print(f"gitignore updated (+{', '.join(still_missing)}): {gitignore}")


def _copy_tree(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)


def _copy_registry(dest_registry: Path) -> None:
    if dest_registry.exists():
        shutil.rmtree(dest_registry)
    dest_registry.mkdir(parents=True, exist_ok=True)
    src = ROOT / "registry"
    for name in ("catalog.json", "jurisdictions", "frameworks", "platforms"):
        item = src / name
        if item.is_file():
            shutil.copy2(item, dest_registry / name)
        elif item.is_dir():
            shutil.copytree(item, dest_registry / name)
    sources = dest_registry / "sources"
    sources.mkdir(exist_ok=True)
    keep = src / "sources" / ".gitkeep"
    if keep.is_file():
        shutil.copy2(keep, sources / ".gitkeep")
    else:
        (sources / ".gitkeep").write_text("", encoding="utf-8")


def _engine_marker(*, layout: str) -> dict:
    return {
        "name": "privacy-compliance-engine",
        "version": VERSION,
        "layout": layout,
        "repo": REPO_URL,
        "note": "Write audit artifacts under the audited repo: privacy-audit/run-<id>/",
    }


def _mcp_entry(engine_root: Path) -> dict:
    """Absolute-path stdio entry (works without ${CURSOR_PLUGIN_ROOT} expansion)."""
    run_mjs = engine_root / "mcp-server" / "run.mjs"
    return {
        "command": "node",
        "args": [str(run_mjs)],
        "env": {"PRIVACY_ENGINE_ROOT": str(engine_root)},
    }


def _write_mcp_registration(engine_root: Path) -> None:
    payload = {
        "name": MCP_SERVER_NAME,
        "description": (
            "Privacy compliance engine MCP (catalog + collectors + artifacts). "
            "Not vendor cloud MCP deepen."
        ),
        "engine_root": str(engine_root),
        "mcpServers": {MCP_SERVER_NAME: _mcp_entry(engine_root)},
    }
    path = engine_root / "mcp.registration.json"
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _build_mcp_server(mcp_dest: Path, *, skip_build: bool) -> None:
    if skip_build:
        print(f"  mcp-server: copied (build skipped) -> {mcp_dest}")
        return
    npm = shutil.which("npm")
    node = shutil.which("node")
    if not npm or not node:
        print(
            "  mcp-server: Node/npm not found — left source only; "
            "run.mjs will build on first start if npm is available later."
        )
        return
    # Reuse monorepo dist when present (offline-friendly for tests / airgap).
    src_dist = ROOT / "mcp-server" / "dist" / "index.js"
    dest_dist = mcp_dest / "dist" / "index.js"
    if src_dist.is_file() and not dest_dist.is_file():
        dist_dir = mcp_dest / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        for item in (ROOT / "mcp-server" / "dist").iterdir():
            if item.is_file():
                shutil.copy2(item, dist_dir / item.name)
        # Still need node_modules for runtime deps — prefer npm ci.

    ci = subprocess.run(
        [npm, "ci"],
        cwd=mcp_dest,
        capture_output=True,
        text=True,
        check=False,
    )
    if ci.returncode != 0:
        print(
            "  mcp-server: npm ci failed "
            f"(exit {ci.returncode}); run.mjs may build later.\n"
            f"  {(ci.stderr or ci.stdout)[:400]}"
        )
        return
    build = subprocess.run(
        [npm, "run", "build"],
        cwd=mcp_dest,
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode != 0:
        print(
            "  mcp-server: npm run build failed "
            f"(exit {build.returncode}).\n"
            f"  {(build.stderr or build.stdout)[:400]}"
        )
        return
    print(f"  mcp-server: built -> {mcp_dest / 'dist' / 'index.js'}")


def _install_mcp_server(engine_root: Path, *, skip_build: bool = False) -> None:
    """Copy mcp-server sources (+ manifests) under an engine/plugin root and build."""
    src = ROOT / "mcp-server"
    if not (src / "package.json").is_file():
        print("  mcp-server: source missing — skipped")
        return
    dest = engine_root / "mcp-server"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for name in MCP_SERVER_FILES:
        item = src / name
        if item.is_file():
            shutil.copy2(item, dest / name)
    src_dir = src / "src"
    if src_dir.is_dir():
        shutil.copytree(src_dir, dest / "src")
    _build_mcp_server(dest, skip_build=skip_build)
    _write_mcp_registration(engine_root)


def _copy_plugin_mcp_manifests(
    plugin_dest: Path, *, names: tuple[str, ...]
) -> None:
    """Ship selected MCP manifests at plugin root (native discovery + pin)."""
    for name in names:
        src = ROOT / name
        if src.is_file():
            shutil.copy2(src, plugin_dest / name)
    # Drop stale Claude-only manifest from older Cursor plugin installs so
    # auto-discovery cannot prefer ${CLAUDE_PLUGIN_ROOT} over the pin.
    if ".mcp.json" not in names:
        stale = plugin_dest / ".mcp.json"
        if stale.is_file():
            stale.unlink()
            print(f"  mcp: removed stale {stale.name} from plugin (Cursor pin uses mcp.json)")


def _merge_user_mcp_config(path: Path, engine_root: Path) -> bool:
    """Insert/replace privacy-compliance entry in a user MCP JSON file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data: dict = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except json.JSONDecodeError:
            print(f"  mcp register: skip unreadable {path}")
            return False
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        servers = {}
    servers[MCP_SERVER_NAME] = _mcp_entry(engine_root)
    data["mcpServers"] = servers
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return True


def _remove_user_mcp_entry(path: Path) -> bool:
    """Remove privacy-compliance from a user MCP JSON file if present."""
    if not path.is_file():
        return False
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        print(f"  mcp heal: skip unreadable {path}")
        return False
    if not isinstance(loaded, dict):
        return False
    servers = loaded.get("mcpServers")
    if not isinstance(servers, dict) or MCP_SERVER_NAME not in servers:
        return False
    del servers[MCP_SERVER_NAME]
    loaded["mcpServers"] = servers
    path.write_text(json.dumps(loaded, indent=2) + "\n", encoding="utf-8")
    return True


def _heal_paths_for_agent(agent: str, layout: AgentSkillLayout) -> tuple[Path, ...]:
    """User MCP paths to scrub when this agent embeds plugin MCP."""
    primary = USER_MCP_CONFIG_PATHS.get(agent, ())
    return tuple(dict.fromkeys((*primary, *layout.mcp_heal_extra_paths)))


def _heal_plugin_mcp_dual_registration(agent: str, layout: AgentSkillLayout) -> None:
    """Drop stale user-mcp.json copies when the plugin already embeds MCP."""
    removed = []
    for path in _heal_paths_for_agent(agent, layout):
        try:
            if _remove_user_mcp_entry(path):
                removed.append(path)
        except OSError as exc:
            print(f"  mcp heal: could not update {path}: {exc}")
    if removed:
        print(
            "  mcp heal: removed stale "
            f"'{MCP_SERVER_NAME}' from "
            + ", ".join(str(p) for p in removed)
        )


def _sibling_plugin_blocks_user_merge(agent: str) -> Path | None:
    """If another agent’s plugin already embeds MCP on a shared host, skip merge."""
    # Gemini CLI user mcp.json must not coexist with Antigravity plugin MCP.
    if agent == "gemini":
        return _plugin_mcp_root_if_present(AGENT_LAYOUTS["antigravity"])
    return None


def _register_mcp_for_agent(
    agent: str,
    engine_root: Path,
    *,
    scope: str,
    layout: AgentSkillLayout,
) -> None:
    """Merge absolute MCP entry into known user configs (user scope only)."""
    if scope != "user":
        return
    if _layout_embeds_plugin_mcp(layout):
        # Invariant: plugin agents never merge — heal path is separate.
        raise SystemExit(
            f"MCP invariant: refused user-mcp merge for plugin agent {agent!r}"
        )
    blocked_by = _sibling_plugin_blocks_user_merge(agent)
    if blocked_by is not None:
        # Shared host already has plugin MCP — scrub this agent’s user paths.
        removed = []
        for path in USER_MCP_CONFIG_PATHS.get(agent, ()):
            try:
                if _remove_user_mcp_entry(path):
                    removed.append(path)
            except OSError as exc:
                print(f"  mcp heal: could not update {path}: {exc}")
        print(
            f"  mcp: skip user merge for {agent} — plugin MCP already at "
            f"{blocked_by} (one registration path only)"
            + (
                f"; removed stale entry from {', '.join(str(p) for p in removed)}"
                if removed
                else ""
            )
        )
        return
    paths = USER_MCP_CONFIG_PATHS.get(agent, ())
    if not paths:
        reg = engine_root / "mcp.registration.json"
        print(
            f"  mcp: no user config path for {agent}; "
            f"import {reg} manually if needed"
        )
        return
    written = []
    for path in paths:
        try:
            if _merge_user_mcp_config(path, engine_root):
                written.append(path)
        except OSError as exc:
            print(f"  mcp register: could not write {path}: {exc}")
    if written:
        print(
            "  mcp registered in: "
            + ", ".join(str(p) for p in written)
            + " (toggle off in the agent UI if unused)"
        )
    else:
        reg = engine_root / "mcp.registration.json"
        print(
            f"  mcp: no user config written; import {reg} manually if needed"
        )


def _install_runtime(engine_dir: Path, *, skip_mcp_build: bool = False) -> None:
    """Materialize portable runtime next to the skill (registry/collectors/scripts/mcp)."""
    if engine_dir.exists():
        shutil.rmtree(engine_dir)
    engine_dir.mkdir(parents=True, exist_ok=True)
    _copy_registry(engine_dir / "registry")
    _copy_tree(ROOT / "collectors", engine_dir / "collectors")
    scripts_dest = engine_dir / "scripts"
    scripts_dest.mkdir(parents=True, exist_ok=True)
    for name in engine_script_names():
        src = ROOT / "scripts" / name
        if not src.is_file():
            raise SystemExit(f"missing essential script: {src}")
        shutil.copy2(src, scripts_dest / name)
    _install_mcp_server(engine_dir, skip_build=skip_mcp_build)
    (engine_dir / "ENGINE_ROOT.json").write_text(
        json.dumps(_engine_marker(layout="skill-engine-bundle"), indent=2) + "\n",
        encoding="utf-8",
    )


def _prepare_dest(dest: Path, *, update: bool, force: bool) -> None:
    if dest.exists():
        if not (update or force):
            raise SystemExit(
                f"destination exists (use --update or --force): {dest}"
            )
        if update and not force:
            print(f"updating existing install → {dest}")
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)


def _install_copy(
    dest: Path, *, update: bool, force: bool, skip_mcp_build: bool = False
) -> None:
    """Skill-folder install with nested engine/ runtime (non-Cursor agents)."""
    _prepare_dest(dest, update=update, force=force)
    shutil.copytree(SKILL_SRC, dest)
    _install_runtime(dest / "engine", skip_mcp_build=skip_mcp_build)
    print(f"installed {SKILL_NAME} (+ engine runtime + mcp) -> {dest}")


def _install_plugin_bundle(
    dest: Path,
    *,
    update: bool,
    force: bool,
    skip_mcp_build: bool = False,
    mcp_manifests: tuple[str, ...] = ("mcp.json", ".mcp.json"),
) -> None:
    """Install as a Cursor-style local plugin (parity with From GitHub Repository)."""
    _prepare_dest(dest, update=update, force=force)
    dest.mkdir(parents=True, exist_ok=True)

    # Agent Plugins 1.0 root manifest.
    root_plugin = ROOT / "plugin.json"
    if root_plugin.is_file():
        shutil.copy2(root_plugin, dest / "plugin.json")
    else:
        (dest / "plugin.json").write_text(
            json.dumps(
                {
                    "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
                    "name": SKILL_NAME,
                    "version": VERSION,
                    "description": "Privacy compliance investigation plugin.",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    # Cursor plugin overlay.
    cursor_meta = dest / ".cursor-plugin"
    cursor_meta.mkdir(parents=True, exist_ok=True)
    src_cursor_plugin = ROOT / ".cursor-plugin" / "plugin.json"
    if src_cursor_plugin.is_file():
        shutil.copy2(src_cursor_plugin, cursor_meta / "plugin.json")
    else:
        (cursor_meta / "plugin.json").write_text(
            json.dumps(
                {
                    "name": SKILL_NAME,
                    "version": VERSION,
                    "description": "Privacy compliance investigation plugin.",
                    "skills": "./skills/",
                    "mcpServers": "./mcp.json",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    # Skills only — runtime lives at plugin root (no nested engine/).
    skills_dest = dest / "skills" / SKILL_NAME
    shutil.copytree(SKILL_SRC, skills_dest)

    # Marketplace logo / icons (Cursor expects assets/logo.svg).
    assets_src = ROOT / "assets"
    if assets_src.is_dir():
        _copy_tree(assets_src, dest / "assets")

    # Runtime at plugin root so PLUGIN_ROOT / resolve_engine_root work.
    _copy_registry(dest / "registry")
    _copy_tree(ROOT / "collectors", dest / "collectors")
    scripts_dest = dest / "scripts"
    scripts_dest.mkdir(parents=True, exist_ok=True)
    for name in engine_script_names():
        src = ROOT / "scripts" / name
        if not src.is_file():
            raise SystemExit(f"missing essential script: {src}")
        shutil.copy2(src, scripts_dest / name)

    _copy_plugin_mcp_manifests(dest, names=mcp_manifests)
    # Host-specific plugin meta only — never drop Claude's .claude-plugin
    # (pin → .mcp.json) into Cursor/Antigravity local plugins.
    if ".cursor" in dest.parts and "plugins" in dest.parts:
        host_metas: tuple[str, ...] = ()  # .cursor-plugin written above
    elif ".gemini" in dest.parts and "plugins" in dest.parts:
        host_metas = (".antigravity-plugin",)
    else:
        host_metas = (".claude-plugin", ".codex-plugin", ".antigravity-plugin")
    for meta_name in host_metas:
        meta_src = ROOT / meta_name
        if meta_src.is_dir():
            meta_dest = dest / meta_name
            if meta_dest.exists():
                shutil.rmtree(meta_dest)
            shutil.copytree(meta_src, meta_dest)
    # Scrub cross-host metas left by older installers.
    allowed_metas = set(host_metas) | {".cursor-plugin"}
    for stale_meta in (".claude-plugin", ".codex-plugin", ".antigravity-plugin"):
        if stale_meta in allowed_metas:
            continue
        stale_path = dest / stale_meta
        if stale_path.is_dir():
            shutil.rmtree(stale_path)
            print(f"  plugin: removed stale {stale_meta}/ from {dest}")

    _install_mcp_server(dest, skip_build=skip_mcp_build)

    layout_name = (
        "antigravity-local-plugin"
        if ".gemini" in dest.parts and "plugins" in dest.parts
        else "cursor-local-plugin"
    )
    (dest / "ENGINE_ROOT.json").write_text(
        json.dumps(_engine_marker(layout=layout_name), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"installed plugin {SKILL_NAME} (+ mcp) -> {dest}")


def _dest_parents(
    layout: AgentSkillLayout,
    *,
    scope: str,
    project_root: Path | None,
) -> list[Path]:
    if scope == "project":
        assert project_root is not None
        return [project_root / rel for rel in layout.project_dirs]
    return list(layout.user_dirs)


def _prompt_agent() -> str:
    print("Install Global Privacy Compliance Auditor — choose a platform:\n")
    for num, _key, label in MENU:
        print(f"  {num}) {label}")
    print()
    raw = input("Enter number [1-9]: ").strip()
    for num, key, _label in MENU:
        if raw == num:
            return key
    raise SystemExit(f"invalid choice: {raw!r} (expected 1-9)")


def _install_agent(
    agent: str,
    *,
    scope: str,
    project_root: Path | None,
    update: bool,
    force: bool,
    ensure_gitignore: bool,
    skip_mcp_build: bool,
    register_mcp: bool,
) -> None:
    layout = AGENT_LAYOUTS[agent]
    if scope == "project":
        print(PROJECT_SCOPE_WARNING, end="")
        assert project_root is not None
        if ensure_gitignore:
            _ensure_gitignore(project_root, layout.gitignore)
        else:
            print(
                "Reminder: add these to .gitignore so the skill does not land in PRs: "
                + ", ".join(layout.gitignore)
            )

    print(f"docs: {layout.docs}")

    engine_roots: list[Path] = []
    plugin_installed = False

    # User-scope plugin install (Cursor / Antigravity): same model as From GitHub.
    if scope == "user" and layout.plugin_user_paths:
        for plugin_dest in layout.plugin_user_paths:
            _install_plugin_bundle(
                plugin_dest,
                update=update,
                force=force,
                skip_mcp_build=skip_mcp_build,
                mcp_manifests=layout.plugin_mcp_manifests,
            )
            engine_roots.append(plugin_dest)
            plugin_installed = True

    parents = _dest_parents(layout, scope=scope, project_root=project_root)
    for parent in parents:
        skill_dest = parent / SKILL_NAME
        _install_copy(
            skill_dest,
            update=update,
            force=force,
            skip_mcp_build=skip_mcp_build,
        )
        engine_roots.append(skill_dest / "engine")

    # Invariant: exactly one registration path per user-scope install.
    # plugin_user_paths → embed MCP in plugin + heal user configs (never merge).
    # else → optional user-config merge (or skip if a sibling plugin already embeds).
    if scope == "user" and _layout_embeds_plugin_mcp(layout):
        if not plugin_installed:
            print(
                f"  mcp warning: {agent} expects plugin MCP under "
                f"{', '.join(str(p) for p in layout.plugin_user_paths)} "
                "but no plugin was installed this run"
            )
        _heal_plugin_mcp_dual_registration(agent, layout)
        pin = (
            layout.plugin_mcp_manifests[0]
            if layout.plugin_mcp_manifests
            else "mcp.json"
        )
        print(f"  mcp: plugin-embedded only ({pin})")
        if register_mcp is False:
            print(
                "  note: --no-register-mcp is a no-op for plugin MCP agents"
            )
    elif register_mcp and engine_roots:
        _register_mcp_for_agent(
            agent, engine_roots[0], scope=scope, layout=layout
        )

    print(layout.native_hint)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Install the privacy auditor skill (+ runtime) into agent skill "
            "directories. Default scope is user-level so audit targets stay clean."
        ),
        epilog=(
            "Artifacts belong in the audited repo under privacy-audit/run-<id>/. "
            "Skill/runtime stay in the agent environment (or this installer output)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--agent",
        choices=AGENT_CHOICES,
        default=None,
        help="Target agent (omit for interactive menu). 'all' installs every user layout.",
    )
    parser.add_argument(
        "--scope",
        choices=["project", "user"],
        default="user",
        help="user (default): home skill dirs; project: only for this engine monorepo",
    )
    parser.add_argument(
        "--project-root",
        default=".",
        help="Used only with --scope project (destination repo root)",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Refresh an existing install from this engine checkout",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing install without the softer --update message",
    )
    parser.add_argument(
        "--ensure-gitignore",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="With --scope project, append skill paths to .gitignore (default: true)",
    )
    parser.add_argument(
        "--skip-mcp-build",
        action="store_true",
        help="Copy mcp-server sources without npm ci/build (offline / CI speed)",
    )
    parser.add_argument(
        "--register-mcp",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "With --scope user, merge privacy-compliance into known agent MCP "
            "config files (default: true; skipped when the plugin embeds MCP)"
        ),
    )
    args = parser.parse_args()

    _assert_mcp_layout_invariants()

    if not SKILL_SRC.is_dir():
        raise SystemExit(f"skill source missing: {SKILL_SRC}")

    agent = args.agent or _prompt_agent()
    project_root: Path | None = None
    if args.scope == "project":
        project_root = Path(args.project_root).resolve()

    agents = list(AGENT_LAYOUTS) if agent == "all" else [agent]
    if agent == "all" and args.scope == "project":
        raise SystemExit("--agent all is only supported with --scope user")

    for name in agents:
        print(f"\n=== {name} ===")
        _install_agent(
            name,
            scope=args.scope,
            project_root=project_root,
            update=args.update or args.force,
            force=args.force,
            ensure_gitignore=args.ensure_gitignore,
            skip_mcp_build=args.skip_mcp_build,
            register_mcp=args.register_mcp,
        )

    print(
        "\nNext: open the app repo you want to audit and ask for the privacy audit. "
        "Do not re-run install against the audit target. "
        "Artifacts appear under privacy-audit/run-<id>/ in that repo. "
        f"To refresh after updating this engine ({ROOT}): "
        "python3 scripts/install_skill.py --agent <name> --update"
    )
    print(
        "MCP: plugin installs ship mcp.json / .mcp.json; skill installs ship "
        "engine/mcp-server + mcp.registration.json. User-scope may merge "
        f"'{MCP_SERVER_NAME}' into known agent MCP configs (disable with "
        "--no-register-mcp)."
    )
    if "cursor" in agents or agent == "all":
        print(
            "Note (Cursor): user-scope CLI installs ~/.cursor/plugins/local/"
            f"{SKILL_NAME}/ as a plugin (with MCP). Run Developer: Reload Window "
            "if needed. Skill mirrors under ~/.agents/skills and ~/.cursor/skills "
            "remain for discovery; Sync Skills applies to ~/.cursor/skills/ for "
            "Cloud Agents."
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EOFError:
        print(
            "\nNo interactive input. Pass --agent cursor|vscode-copilot|claude-code|"
            "codex|windsurf|gemini|opencode|antigravity|all",
            file=sys.stderr,
        )
        raise SystemExit(2)
