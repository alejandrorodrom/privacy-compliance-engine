# Adapter: Codex / ChatGPT desktop skills

## Install skill

```bash
python3 scripts/install_skill.py --agent codex --scope project --project-root <your-app-repo>
```

→ `<repo>/.agents/skills/global-privacy-compliance-auditor/`

Local marketplace stub: `.agents/plugins/marketplace.json` (see `docs/local-marketplace.md`).

## MCP

```bash
cd mcp-server && npm install && npm run build
```

Stdio: `node mcp-server/dist/index.js` with repo root as cwd.

Investigation aid only.
