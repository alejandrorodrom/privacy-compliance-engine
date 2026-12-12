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
| Antigravity | `.antigravity-plugin/plugin.json` (`agy plugin install`); fallback `install_skill.py --agent antigravity` |
| Gemini CLI / OpenCode | Skill dirs via `install_skill.py --agent gemini\|opencode` (engine runtime included) |

## Native install (summary)

- **Copilot:** *Chat: Install Plugin from Source* → GitHub URL, or Add Marketplace → `owner/repo`
- **Claude Code:** `/plugin install owner/repo` or `claude plugin marketplace add owner/repo`
- **Codex:** `codex plugin marketplace add owner/repo` then `codex plugin add …`
- **Devin:** Customize → Plugins → From repository
- **Cursor:** Customize → Plugins → + Add → From GitHub Repository → `owner/repo`
- **Antigravity:** `agy plugin install https://github.com/owner/repo`
- **Gemini / OpenCode:** prefer `install_skill.py` so `engine/` ships with the skill

## Unified fallback

```bash
python3 scripts/install_skill.py --agent all --update
# or one host: --agent gemini | opencode | antigravity | …
```

## MCP (bundled)

**privacy-compliance MCP** (`mcp-server/`) wraps the same engine scripts the skill uses. **Vendor** MCPs are separate (live deepen only).

Shipped for every install path:

| Path | How MCP is wired |
|---|---|
| Native Cursor / Agent Plugins | Root `mcp.json` (`${CURSOR_PLUGIN_ROOT}`) |
| Native Claude Code | Root `.mcp.json` (`${CLAUDE_PLUGIN_ROOT}`) |
| `install_skill.py` (all agents) | Copies `mcp-server/` + `run.mjs`, builds when Node is available, writes `mcp.registration.json`; plugin agents embed MCP in the local plugin, others merge into known user MCP configs (`--no-register-mcp` to skip) |

Launcher: `mcp-server/run.mjs` (builds `dist/` on first start if missing). Verify with MCP tool `engine_info`. Artifacts still target the audited repo (`privacy-audit/`).

Disclaimer: investigation aid only; not legal advice; not certification.
