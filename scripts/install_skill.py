#!/usr/bin/env python3
"""Install the portable skill into agent-specific skill directories."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_SRC = ROOT / "skills" / "global-privacy-compliance-auditor"
SKILL_NAME = "global-privacy-compliance-auditor"

AGENT_PATHS = {
    "codex": (".agents/skills", Path.home() / ".agents" / "skills"),
    "claude-code": (".claude/skills", Path.home() / ".claude" / "skills"),
    "cursor": (".agents/skills", Path.home() / ".agents" / "skills"),
    "vscode-copilot": (".github/skills", Path.home() / ".github" / "skills"),
    "windsurf": (".windsurf/skills", Path.home() / ".codeium" / "windsurf" / "skills"),
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", required=True, choices=sorted(AGENT_PATHS))
    parser.add_argument("--scope", choices=["project", "user"], default="project")
    parser.add_argument("--project-root", default=".")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    project_rel, user_abs = AGENT_PATHS[args.agent]
    if args.scope == "project":
        dest_parent = Path(args.project_root).resolve() / project_rel
    else:
        dest_parent = user_abs
    dest = dest_parent / SKILL_NAME

    if dest.exists():
        if not args.force:
            raise SystemExit(f"destination exists (use --force): {dest}")
        shutil.rmtree(dest)

    dest_parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SKILL_SRC, dest)
    print(f"installed {SKILL_NAME} -> {dest}")

    # Windsurf also reads .agents/skills/; mirror when installing at project scope.
    if args.agent == "windsurf" and args.scope == "project":
        compat = Path(args.project_root).resolve() / ".agents" / "skills" / SKILL_NAME
        if compat.exists():
            if args.force:
                shutil.rmtree(compat)
            else:
                print(f"compat path exists (skip): {compat}")
                return 0
        compat.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(SKILL_SRC, compat)
        print(f"compat mirror -> {compat}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
