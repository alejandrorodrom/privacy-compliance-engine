<p align="center">
  <img src="assets/logo.svg" alt="Global Privacy Compliance Auditor" width="128" height="128">
</p>

# Global Privacy Compliance Auditor

Engineering scaffold for privacy/compliance **investigations** of repositories and declared cloud platforms. One portable skill + data modules (laws, standards, platforms). **Not legal advice. Not ISO/SOC/STAR certification.**

Spanish guide: [`README.es.md`](README.es.md)

## What you get

- Skill: `skills/global-privacy-compliance-auditor/` (initial questionnaire → scan → collectors → compliance report)
- Registry: jurisdictions, frameworks (ISO/NIST/ASVS baseline + optionals), platforms
- Read-only inventory scanner + MCP stdio server (optional)
- Collectors that probe **user-owned** CLI sessions without capturing secrets
- Audit artifacts under the **audited repo**: `privacy-audit/run-<id>/`
- Adapters: Copilot, Windsurf/Devin, Cursor, Codex, Claude Code

## Authority order

1. Binding law modules  
2. Guidance frameworks (baseline ISO 27701/27001, NIST PF, ASVS)  
3. Platform plus checks  

## Requirements

| Runtime | Version | Notes |
|---|---|---|
| **Python** | **≥ 3.10** | Scripts, collectors, tests. **Stdlib only** — no `pip install` for the engine itself. |
| **Node.js** | **≥ 20** | Only if you build/run the MCP server (`mcp-server/`). See `mcp-server/package.json`. |

## Install (pick one)

Install the skill/plugin into the **agent environment**, then open the app you want to audit. Do **not** copy tooling into the product repo.

### Option A — Native (by platform)

| Platform | One-step install |
|---|---|
| **VS Code + Copilot** | Command Palette → *Chat: Install Plugin from Source* → paste `https://github.com/alejandrorodrom/privacy-compliance-engine` (or Add Marketplace → `alejandrorodrom/privacy-compliance-engine`) |
| **Claude Code** | `/plugin install alejandrorodrom/privacy-compliance-engine` |
| **Codex** | `codex plugin marketplace add alejandrorodrom/privacy-compliance-engine` then `codex plugin add global-privacy-compliance-auditor@privacy-compliance-engine` |
| **Devin / Windsurf** | Customize → Plugins → *Add plugin* → *From repository* → `alejandrorodrom/privacy-compliance-engine` |
| **Cursor** | Customize → Plugins → **+ Add** → **From GitHub Repository** → `alejandrorodrom/privacy-compliance-engine` |

Then: open the **app repo** → ask for the privacy audit → artifacts appear under `privacy-audit/` in that repo.

### Option B — One command (any platform)

From a checkout of this engine (developers / fallback when the UI path is unavailable):

```bash
python3 scripts/install_skill.py                  # didactic menu
python3 scripts/install_skill.py --agent cursor   # or: vscode-copilot | claude-code | codex | windsurf | all
python3 scripts/install_skill.py --agent all --update
```

This installs into the agent environment. For **Cursor**, the CLI also creates a **local plugin** under `~/.cursor/plugins/local/` (same model as *From GitHub Repository*). Other agents get the skill + portable `engine/` runtime in user skill dirs. After you `git pull` this repo, re-run with `--update`.

| Piece | Where |
|---|---|
| Skill + registry + collectors | Agent install (plugin or `~/.…/skills/…/engine/`) |
| Report / findings / inventory | `<audited-repo>/privacy-audit/<run_id>/` — short landing `compliance-report.*` (P0/P1) at run root; full detail in `findings/` + JSON; frameworks under `frameworks/` |

**Cloud depth:** live platform evidence prefers the user’s **official MCP / marketplace plugin / session CLI** (access-prep probes first, asks only if missing). Access OK ≠ coverage — deepen after whoami. The registry lists known connectors as a shortcut — unmapped vendors follow the same ad-hoc flow (no invented collectors). Engine collectors are read-only; optional `--allow-api-token-reads` lets child CLIs inherit API tokens without Python reading values. Stack heuristics may mark controls `not_applicable` (e.g. droplet checks on App Platform-like accounts).

### `install_skill.py` flags

| Flag | Default | Notes |
|---|---|---|
| `--agent` | *(menu if omitted)* | `cursor`, `vscode-copilot`, `claude-code`, `codex`, `windsurf`, `all` |
| `--scope` | `user` | `user` or `project` (project only for this monorepo) |
| `--update` | off | Refresh an existing install |
| `--force` | off | Overwrite without the softer update message |
| `--project-root` | `.` | Only with `--scope project` |

```bash
python3 scripts/install_skill.py --help
```

## Quick start (developers)

```bash
# Validate catalog
python3 scripts/validate_normative_catalog.py

# Demo audit run + report (writes under cwd/privacy-audit/ by default)
python3 scripts/write_audit_artifact.py demo --target /path/to/app

# Inventory scan (identifiers only)
python3 skills/global-privacy-compliance-auditor/scripts/privacy_inventory.py \
  --root /path/to/app --output /tmp/privacy-inventory.json

# Suggest platforms from repo signals (+ optional CLI probes)
python3 scripts/suggest_platforms.py --root /path/to/app
python3 scripts/suggest_platforms.py --root /path/to/app --probe

# MCP (optional)
cd mcp-server && npm install && npm run build

# Package ZIPs
python3 scripts/package_release.py
```

## Evaluation modes

Ask first (didactic prompts and reports match the chat language — any locale, not only Spanish/English):

1. **jurisdiction** — local law modules (show country/region + law, not bare ids)  
2. **global_standards** — baseline four frameworks only  
3. **combined** — law + baseline (+ optional extras)

Missing country → GitHub issue template + optional standards mode. See `.github/ISSUE_TEMPLATE/suggest-jurisdiction-module.yml`.

## Hard limits

- Read-only by default; production writes need per-change confirmation  
- Never read/echo/store secrets  
- Signals ≠ proof of processing; gaps ≠ automatic non-compliance  
- Orchestrator autonomous runtime is **spec only** in this starter  

## Docs

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — comment / docstring conventions  
- [`docs/architecture-patterns.md`](docs/architecture-patterns.md)  
- [`docs/normative-corpus.md`](docs/normative-corpus.md)  
- [`docs/local-marketplace.md`](docs/local-marketplace.md)  
- Adapters under `adapters/*/`
