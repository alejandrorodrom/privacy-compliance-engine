#!/usr/bin/env python3
"""Install the portable skill into the skill directories each agent documents.

Default is --scope user so auditing an external repo does not copy tooling
into the product under review. Use --scope project only for this engine
monorepo or an explicit local skill checkout.

Every destination below is taken from that product's docs (not inventing a
"primary" vs "mirror" split). When a vendor lists several valid paths, we
install into all of them so discovery works on every surface they support.
"""

from __future__ import annotations

import argparse
import shutil
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_SRC = ROOT / "skills" / "global-privacy-compliance-auditor"
SKILL_NAME = "global-privacy-compliance-auditor"


@dataclass(frozen=True)
class AgentSkillLayout:
    """Paths from vendor docs for one --agent value."""

    # Relative to --project-root (skills parent dirs)
    project_dirs: tuple[str, ...]
    # Absolute user/home skill parent dirs
    user_dirs: tuple[Path, ...]
    # Lines to append to project .gitignore on --scope project
    gitignore: tuple[str, ...]
    # Short citation for --help / errors
    docs: str


# Sources (checked 2026-03):
# - Cursor: https://cursor.com/docs/context/skills
# - Copilot/VS Code: https://code.visualstudio.com/docs/agents/reference/agent-skills-reference
# - Claude Code: https://code.claude.com/docs/en/skills
# - Codex: https://learn.chatgpt.com/docs/build-skills
# - Devin Local (Windsurf): https://docs.windsurf.com/windsurf/cascade/skills
AGENT_LAYOUTS: dict[str, AgentSkillLayout] = {
    "cursor": AgentSkillLayout(
        # Docs: project .agents/skills + .cursor/skills;
        # user ~/.agents/skills + ~/.cursor/skills.
        # ~/.agents/skills is the only path both Agents Window and Terminal UI read.
        project_dirs=(".agents/skills", ".cursor/skills"),
        user_dirs=(
            Path.home() / ".agents" / "skills",
            Path.home() / ".cursor" / "skills",
        ),
        gitignore=(".agents/", ".cursor/skills/"),
        docs="https://cursor.com/docs/context/skills",
    ),
    "vscode-copilot": AgentSkillLayout(
        # Copilot harness table: project .github/skills; personal ~/.copilot/skills.
        # GitHub also documents ~/.agents/skills as a personal location.
        project_dirs=(".github/skills",),
        user_dirs=(
            Path.home() / ".copilot" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        gitignore=(".github/skills/",),
        docs="https://code.visualstudio.com/docs/agents/reference/agent-skills-reference",
    ),
    "claude-code": AgentSkillLayout(
        # Docs: project .claude/skills/<name>; personal ~/.claude/skills/<name>.
        project_dirs=(".claude/skills",),
        user_dirs=(Path.home() / ".claude" / "skills",),
        gitignore=(".claude/skills/",),
        docs="https://code.claude.com/docs/en/skills",
    ),
    "codex": AgentSkillLayout(
        # Docs: REPO .agents/skills; USER $HOME/.agents/skills.
        # Codex still loads legacy .codex/skills and ~/.codex/skills.
        project_dirs=(".agents/skills", ".codex/skills"),
        user_dirs=(
            Path.home() / ".agents" / "skills",
            Path.home() / ".codex" / "skills",
        ),
        gitignore=(".agents/", ".codex/skills/"),
        docs="https://learn.chatgpt.com/docs/build-skills",
    ),
    "windsurf": AgentSkillLayout(
        # Devin Local docs: workspace .devin/skills (also .agents/skills and
        # legacy .windsurf/skills); global ~/.config/devin/skills (also ~/.agents/skills).
        project_dirs=(".devin/skills", ".agents/skills", ".windsurf/skills"),
        user_dirs=(
            Path.home() / ".config" / "devin" / "skills",
            Path.home() / ".agents" / "skills",
        ),
        gitignore=(".devin/", ".windsurf/", ".agents/"),
        docs="https://docs.windsurf.com/windsurf/cascade/skills",
    ),
}

PROJECT_SCOPE_WARNING = """\
WARNING: --scope project copies the skill into the project tree.
Do NOT use this on a repository you only intend to audit (read-only target).
Happy path: --scope user (default), then open any repo and ask for the audit.
Skill / registry / collectors / audit-runs/ live in the engine clone (or user install).
The audit target should stay free of skill/install writes.
"""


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


def _install_copy(dest: Path, *, force: bool) -> None:
    if dest.exists():
        if not force:
            raise SystemExit(f"destination exists (use --force): {dest}")
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SKILL_SRC, dest)
    print(f"installed {SKILL_NAME} -> {dest}")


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


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Install the portable privacy auditor skill into the directories "
            "documented by each agent. Default scope is user-level so audit "
            "targets stay unmodified."
        ),
        epilog=(
            "Skill location ≠ audit target. Install once with --scope user; "
            "point inventory/MCP at the target path. Prefer running collectors "
            "and writing audit-runs/ from the engine clone."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--agent", required=True, choices=sorted(AGENT_LAYOUTS))
    parser.add_argument(
        "--scope",
        choices=["project", "user"],
        default="user",
        help="user (default): home skill dirs from vendor docs; project: only for this engine monorepo",
    )
    parser.add_argument(
        "--project-root",
        default=".",
        help="Used only with --scope project (destination repo root)",
    )
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--ensure-gitignore",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="With --scope project, append skill paths to .gitignore (default: true)",
    )
    args = parser.parse_args()

    layout = AGENT_LAYOUTS[args.agent]
    project_root: Path | None = None
    if args.scope == "project":
        print(PROJECT_SCOPE_WARNING, end="")
        project_root = Path(args.project_root).resolve()
        if args.ensure_gitignore:
            _ensure_gitignore(project_root, layout.gitignore)
        else:
            print(
                "Reminder: add these to .gitignore so the skill does not land in PRs: "
                + ", ".join(layout.gitignore)
            )

    parents = _dest_parents(layout, scope=args.scope, project_root=project_root)
    print(f"docs: {layout.docs}")
    for parent in parents:
        _install_copy(parent / SKILL_NAME, force=args.force)

    if args.scope == "user":
        print(
            "Next: open any app repo in the agent and request the audit. "
            "Do not re-run install against the audit target. "
            f"Keep audit-runs/ under the engine root ({ROOT})."
        )
        if args.agent == "cursor":
            print(
                "Note: enable Sync Skills (Settings → Agents) if you need "
                "~/.cursor/skills/ in Cloud Agents; ~/.agents/skills is local-only."
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
