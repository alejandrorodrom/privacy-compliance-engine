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
| Devin / Windsurf | `.devin-plugin/plugin.json` + `skills/*/SKILL.md` (Install *From repository*); Windsurf also via `install_skill.py` |
| Cursor | `.cursor-plugin/marketplace.json` + `.cursor-plugin/plugin.json` (Customize → Plugins → From GitHub Repository); fallback `install_skill.py` |
| Antigravity | `.antigravity-plugin/plugin.json` (`agy plugin install`); fallback `install_skill.py --agent antigravity` |
| Gemini CLI | Root `gemini-extension.json` (`gemini extensions install`) or `install_skill.py --agent gemini` (engine runtime) |
| OpenCode | Skill dirs via `install_skill.py --agent opencode` (engine runtime included) |

## Native install (summary)

- **Copilot:** *Chat: Install Plugin from Source* → GitHub URL, or Add Marketplace → `owner/repo`
- **Claude Code:** `/plugin install owner/repo` or `claude plugin marketplace add owner/repo`
- **Codex:** `codex plugin marketplace add owner/repo` then `codex plugin add …`
- **Devin:** Customize → Plugins → From repository
- **Cursor:** Customize → Plugins → + Add → From GitHub Repository → `owner/repo`
- **Antigravity:** `agy plugin install https://github.com/owner/repo`
- **Gemini:** `gemini extensions install https://github.com/owner/repo` (uses `gemini-extension.json`) or prefer `install_skill.py` so `engine/` ships beside the skill
- **OpenCode:** prefer `install_skill.py` so `engine/` ships with the skill

## Store readiness (repo)

Repo checklist for curated marketplaces (submission itself is **external** — publish forms, identity verification, partner allowlists):

| Check | Where |
|---|---|
| SPDX `license: "MIT"` | Root + Cursor / Claude / Codex / Antigravity / Devin manifests |
| Codex listing ≤30 chars | `interface.displayName`, `shortDescription` |
| Listing screenshots | `assets/screenshots/` referenced from `.codex-plugin/plugin.json` |
| Devin manifest | `.devin-plugin/plugin.json` |
| Gemini gallery manifest | `gemini-extension.json` (add GitHub topic `gemini-cli-extension` in About) |
| Antigravity schema | `.antigravity-plugin/plugin.json` `$schema` — run `agy plugin validate --strict .` before partner submit |

Official store uploads (Cursor publish page, Claude directory, OpenAI plugin directory, Antigravity partner form) are **not** performed by this repo.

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

## Publisher legal URLs

Public pages on the publisher site (for marketplace `homepage` / `privacyPolicyUrl` / `termsOfServiceUrl`):

| Field | URL |
|---|---|
| Homepage / product | `https://rodriguezrom.com/plugins/privacy-compliance-engine` |
| Privacy policy | `https://rodriguezrom.com/plugins/privacy-compliance-engine/privacy` |
| Terms of use | `https://rodriguezrom.com/plugins/privacy-compliance-engine/terms` |
| Support / help | `https://rodriguezrom.com/plugins/privacy-compliance-engine/support` |

Root `plugin.json` (Agent Plugins 1.0) keeps portable fields only; publisher URLs are mirrored under `extensions.com.rodriguezrom.publisher` until clients adopt Agent Plugins 1.1 `privacyPolicyUrl` / `termsOfServiceUrl`. Host-specific manifests (Cursor, Claude, Codex, …) set those URLs at the top level where the host allows.

