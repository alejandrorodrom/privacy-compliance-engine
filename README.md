<p align="center">
  <img src="assets/logo.svg" alt="Global Privacy Compliance Auditor" width="128" height="128">
</p>

# Global Privacy Compliance Auditor

**Privacy/compliance investigations for repositories and declared cloud platforms — as a portable agent skill.**

One skill + data modules (laws, standards, platforms). Install into your coding agent, open the app under audit, and ask for a privacy review. Artifacts land in that repo under `privacy-audit/`.

> **Not legal advice. Not ISO / SOC / STAR certification.** Binding law modules outrank frameworks; platform checks are a plus, never a substitute for either.

Product page: [rodriguezrom.com/plugins/privacy-compliance-engine](https://rodriguezrom.com/plugins/privacy-compliance-engine) · Español: [`README.es.md`](README.es.md)

## Table of contents

- [How it works](#how-it-works)
- [Install](#install)
- [After install](#after-install)
- [What's inside](#whats-inside)
- [Evaluation modes](#evaluation-modes)
- [Hard limits](#hard-limits)
- [Requirements](#requirements)
- [Developer quick start](#developer-quick-start)
- [Docs](#docs)

## How it works

```
  QUESTIONNAIRE     SCAN           COLLECT         EVALUATE        REPORT
 ┌──────────┐    ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
 │ Mode +   │───▶│ Inventory│──▶│ Platform │──▶│ Law /    │──▶│ privacy- │
 │ scope    │    │ signals  │   │ MCP/CLI  │   │ standards│   │ audit/   │
 └──────────┘    └──────────┘   └──────────┘   └──────────┘   └──────────┘
  chat language   read-only      user session    modules         run-<id>/
```

1. **Initial questionnaire** — evaluation mode, jurisdictions/frameworks, product context (any chat language).
2. **Code inventory** — read-only signals (identifiers only; never secret values).
3. **Platform evidence** — probe your CLI/MCP session; ask only if access is missing; deepen after whoami.
4. **Evaluation** — law modules first, then guidance frameworks, then platform plus-checks.
5. **Report** — short landing `compliance-report.*` (P0/P1) + full JSON under the **audited** repo.

Skill and runtime stay in the **agent environment**. Do **not** copy this tooling into the product under audit.

## Install

Install into the agent, then open the app you want to audit.

### Fastest path (any supported agent)

From a checkout of this engine:

```bash
python3 scripts/install_skill.py                  # didactic menu
python3 scripts/install_skill.py --agent cursor   # + vscode-copilot | claude-code | codex | windsurf | gemini | opencode | antigravity | all
python3 scripts/install_skill.py --agent all --update
```

| Flag | Default | Notes |
|---|---|---|
| `--agent` | *(menu if omitted)* | `cursor`, `vscode-copilot`, `claude-code`, `codex`, `windsurf`, `gemini`, `opencode`, `antigravity`, `all` |
| `--scope` | `user` | `user` or `project` (project only for this monorepo) |
| `--update` | off | Refresh an existing install |
| `--force` | off | Overwrite without the softer update message |
| `--register-mcp` | on (user scope) | Merge `privacy-compliance` into known agent MCP configs; `--no-register-mcp` to skip |
| `--skip-mcp-build` | off | Copy `mcp-server/` without `npm ci` / build (offline) |

```bash
python3 scripts/install_skill.py --help
```

### Native install (by platform)

| Platform | One-step install |
|---|---|
| **Grok Build** (Cursor) | Customize → Plugins → **+ Add** → **From GitHub Repository** → `alejandrorodrom/privacy-compliance-engine` · CLI flag: `--agent cursor` (paths still under `~/.cursor/`) |
| **VS Code + Copilot** | Command Palette → *Chat: Install Plugin from Source* → `https://github.com/alejandrorodrom/privacy-compliance-engine` |
| **Claude Code** | `/plugin install alejandrorodrom/privacy-compliance-engine` |
| **Codex** | `codex plugin marketplace add alejandrorodrom/privacy-compliance-engine` then `codex plugin add global-privacy-compliance-auditor@privacy-compliance-engine` |
| **Devin / Windsurf** | Customize → Plugins → *Add plugin* → *From repository* → `alejandrorodrom/privacy-compliance-engine` (ships `.devin-plugin/plugin.json`) · Windsurf also via `--agent windsurf` |
| **Gemini CLI** | Preferred: `python3 scripts/install_skill.py --agent gemini` (ships `engine/` runtime). Also: `gemini extensions install https://github.com/alejandrorodrom/privacy-compliance-engine` (`gemini-extension.json`) |
| **OpenCode** | `python3 scripts/install_skill.py --agent opencode` |
| **Antigravity** | `agy plugin install https://github.com/alejandrorodrom/privacy-compliance-engine` or `--agent antigravity` |

Install today is from **GitHub / this repo** (or `install_skill.py`). Curated agent-store listings are not published yet — see [`docs/local-marketplace.md`](docs/local-marketplace.md).

Adapters: [`adapters/cursor/`](adapters/cursor/), [`adapters/claude-code/`](adapters/claude-code/), [`adapters/codex/`](adapters/codex/), [`adapters/vscode-copilot/`](adapters/vscode-copilot/), [`adapters/windsurf/`](adapters/windsurf/), [`adapters/gemini/`](adapters/gemini/), [`adapters/opencode/`](adapters/opencode/), [`adapters/antigravity/`](adapters/antigravity/).

| Piece | Where |
|---|---|
| Skill + registry + collectors + MCP | Agent install (plugin with `mcp.json` / `.mcp.json`, or `…/engine/` + `mcp-server/`) |
| Report / findings / inventory | `<audited-repo>/privacy-audit/<run_id>/` |

## After install

In the **app repo**, ask in plain language (any locale), for example:

- “Run a privacy compliance audit on this repository”
- “GDPR / LGPD / CCPA review with a compliance report”
- “Standards baseline only (ISO 27701 / 27001, NIST Privacy Framework, ASVS)”

The agent should load `global-privacy-compliance-auditor`, run the questionnaire, and write `privacy-audit/run-<id>/`.

**Engine MCP vs vendor MCP:** install also wires the **privacy-compliance** stdio MCP (same scripts as the skill; toggle in the agent UI). **Cloud depth** still uses your **vendor** MCP / marketplace plugin / session CLI after `access_ok` — access OK ≠ coverage; deepen after whoami. Unmapped vendors use the same ad-hoc flow (no invented collectors). Optional `--allow-api-token-reads` lets child CLIs inherit API tokens without Python reading values.

## What's inside

| Layer | Contents |
|---|---|
| **Skill** | `skills/global-privacy-compliance-auditor/` — questionnaire → scan → collectors → report |
| **Jurisdictions (12)** | Perú LPDP, Colombia 1581, México LFPDPPP, Ecuador LOPDP, Brasil LGPD, Chile, UE GDPR, California CCPA/CPRA, UK GDPR, Argentina 25.326, Uruguay 18.331, Canadá PIPEDA |
| **Frameworks** | Baseline: ISO 27701, ISO 27001, NIST PF, OWASP ASVS · Optional: CSA CCM/CAIQ, NIST CSF, ISO 29134/42001, CIS, OECD, SOC 2 TSC, IAPP (informational) |
| **Platforms (13)** | AWS, GCP, Azure, Cloudflare, DigitalOcean, Supabase, Firebase, Fly, Render, Railway, Netlify, Vercel, generic VPS |
| **Collectors** | Read-only probes of **your** CLI sessions (names/exposure only) |
| **MCP** | Bundled stdio facade under `mcp-server/` (`run.mjs` + root `mcp.json` / `.mcp.json`); same engine scripts as the skill. Vendor MCPs are separate (live deepen only) |
| **Adapters** | Grok Build (Cursor), Claude Code, Codex, VS Code Copilot, Windsurf/Devin, Gemini CLI, OpenCode, Antigravity |

Missing country? [Suggest a jurisdiction module](https://github.com/alejandrorodrom/privacy-compliance-engine/issues/new?template=suggest-jurisdiction-module.yml) or use **global_standards** mode.

## Evaluation modes

Ask first (prompts and reports match the **chat language**):

1. **jurisdiction** — local law modules (country/region + law name, not bare ids)
2. **global_standards** — baseline four frameworks only
3. **combined** — law + baseline (+ optional extras)

## Hard limits

- **Read-only by default** — production writes need per-change confirmation; without write permission, suggest only
- **Never** read, echo, or store secret **values** (tokens/passwords/API keys)
- Code signals are investigation leads, not proof of personal-data processing
- Missing evidence ≠ automatic non-compliance; collector statuses like `needs_manual` / `skipped_by_user` are **not** product gaps
- This tool does **not** issue ISO / SOC / STAR certificates
- Orchestrator autonomous runtime is **spec only** in this starter

## Requirements

| Runtime | Version | Notes |
|---|---|---|
| **Python** | **≥ 3.10** | Scripts, collectors, tests. **Stdlib only** — no `pip install` for the engine itself. |
| **Node.js** | **≥ 20** | For the bundled MCP (`install_skill` builds it when `npm` is available; `run.mjs` can build on first start). Skill Python path works without Node. |

## Developer quick start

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

# MCP ships with plugin / install_skill (mcp.json + mcp-server/run.mjs)
# Manual rebuild if needed:
cd mcp-server && npm ci && npm run build

# Package ZIPs
python3 scripts/package_release.py
```

## Docs

- [`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) — setup, scripts, coding standards
- [`SECURITY.md`](SECURITY.md) / [`SECURITY.es.md`](SECURITY.es.md) — vulnerability reporting
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — Contributor Covenant
- [`LICENSE`](LICENSE) — MIT
- [`docs/architecture-patterns.md`](docs/architecture-patterns.md)
- [`docs/normative-corpus.md`](docs/normative-corpus.md)
- [`docs/local-marketplace.md`](docs/local-marketplace.md)
- [`AGENTS.md`](AGENTS.md) — project instructions for agents working on this repo
