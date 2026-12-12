# <img src="../assets/logo.svg" alt="" width="36" height="36" align="top"> Local marketplaces & plugin install

This repository is both the **plugin** and a **marketplace catalog** for several agent clients. Prefer installing into the agent environment; write audit artifacts under the audited app at `privacy-audit/run-<id>/`.

Repo slug: `alejandrorodrom/privacy-compliance-engine`

Plugin mark: [`assets/logo.svg`](../assets/logo.svg) (512×512, referenced from Cursor / Claude / Codex manifests).

## Manifests shipped

| Client | Manifest / catalog |
|---|---|
| VS Code / Copilot (Agent Plugins 1.0) | Root `plugin.json` (`$schema`) + `.github/plugin/marketplace.json` |
| Claude Code | `.claude-plugin/plugin.json` + `.claude-plugin/marketplace.json` |
| Codex / ChatGPT | `.codex-plugin/plugin.json` + `.agents/plugins/marketplace.json` |
| Devin / Windsurf | `skills/*/SKILL.md` (Install *From repository*) |
| Cursor | `.cursor-plugin/marketplace.json` + `.cursor-plugin/plugin.json` (Customize → Plugins → From GitHub Repository); fallback `install_skill.py` |

## Native install (summary)

- **Copilot:** *Chat: Install Plugin from Source* → GitHub URL, or Add Marketplace → `owner/repo`
- **Claude Code:** `/plugin install owner/repo` or `claude plugin marketplace add owner/repo`
- **Codex:** `codex plugin marketplace add owner/repo` then `codex plugin add …`
- **Devin:** Customize → Plugins → From repository
- **Cursor:** Customize → Plugins → + Add → From GitHub Repository → `owner/repo`

## Unified fallback

```bash
python3 scripts/install_skill.py --agent all --update
```

## MCP (optional)

Build once: `cd mcp-server && npm install && npm run build`. Point stdio MCP at `mcp-server/dist/index.js` with engine/plugin root as cwd when using a full checkout. Artifact outputs should still target the audited repo (`privacy-audit/`).

Disclaimer: investigation aid only; not legal advice; not certification.
