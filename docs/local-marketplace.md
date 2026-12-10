# Local marketplace

This starter ships a local plugin marketplace stub at `.agents/plugins/marketplace.json` for Codex / ChatGPT desktop style installs.

## Use

1. Point the agent/plugin loader at this repository root (or the packaged plugin ZIP).
2. Install the skill via `python3 scripts/install_skill.py --agent codex --scope project`.
3. Build MCP: `cd mcp-server && npm install && npm run build`.
4. Register the stdio MCP server (`node mcp-server/dist/index.js`) as documented in each adapter.

## Not used by

- **GitHub Copilot / VS Code** — use `adapters/vscode-copilot/`.
- **Windsurf / Devin Local** — use `adapters/windsurf/`.

Disclaimer: investigation aid only; not legal advice; not certification.
