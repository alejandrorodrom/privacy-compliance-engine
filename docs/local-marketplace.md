# Local marketplace

This starter ships a local plugin marketplace stub at `.agents/plugins/marketplace.json` for Codex / ChatGPT desktop style installs.

## Use

1. Point the agent/plugin loader at this repository root (or the packaged plugin ZIP) — that is the **engine**, not the app under audit.
2. Install the skill once at user level: `python3 scripts/install_skill.py --agent codex` (default `--scope user`).
3. Build MCP: `cd mcp-server && npm install && npm run build`.
4. Register the stdio MCP server (`node mcp-server/dist/index.js`) with **cwd = engine root**, as documented in each adapter.

Do not install the skill into the audit target. Skill / registry / collectors / `audit-runs/` stay on the engine (or user skill path); the target is scanned read-only.

## Not used by

- **GitHub Copilot / VS Code** — use `adapters/vscode-copilot/` (`~/.copilot/skills/` + `~/.agents/skills/`; not the Codex `plugin.json` marketplace).
- **Windsurf / Devin Local** — use `adapters/windsurf/` (`~/.config/devin/skills/` + `~/.agents/skills/`).
- **Cursor** — use `adapters/cursor/` (`~/.agents/skills/` + `~/.cursor/skills/`; user-scope is the happy path).

Disclaimer: investigation aid only; not legal advice; not certification.
