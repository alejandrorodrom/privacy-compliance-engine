# Adapter: Cursor

## Install skill

```bash
python3 scripts/install_skill.py --agent cursor --scope project --project-root <your-app-repo>
```

→ `<repo>/.agents/skills/global-privacy-compliance-auditor/`

## MCP

Build: `cd mcp-server && npm install && npm run build`.

Register a stdio MCP server pointing at `mcp-server/dist/index.js` with `cwd` set to this starter root (Cursor MCP settings / `mcp.json` as applicable).

## Notes

Follow `SKILL.md` critical rules. Use didactic intake before any scan. Not legal advice / not certification.
