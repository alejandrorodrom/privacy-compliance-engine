# Global Privacy Compliance Auditor (starter)

Engineering scaffold for privacy/compliance **investigations** of repositories and declared cloud platforms. One portable skill + data modules (laws, standards, platforms). **Not legal advice. Not ISO/SOC/STAR certification.**

Spanish guide: [`README.es.md`](README.es.md)

## What you get

- Skill: `skills/global-privacy-compliance-auditor/` (intake → scan → collectors → compliance report)
- Registry: jurisdictions, frameworks (ISO/NIST/ASVS baseline + optionals), platforms
- Read-only inventory scanner + MCP stdio server
- Collectors (high + medium vendors) that probe **user-owned** CLI sessions without capturing secrets
- Audit-run artifacts under `audit-runs/` ending in an **Informe de cumplimiento**
- Adapters: Copilot, Windsurf, Cursor, Codex, Claude Code

## Authority order

1. Binding law modules  
2. Guidance frameworks (baseline ISO 27701/27001, NIST PF, ASVS)  
3. Platform plus checks  

## Requirements

| Runtime | Version | Notes |
|---|---|---|
| **Python** | **≥ 3.10** | Scripts, collectors, tests. **Stdlib only** — no `pip install` for the engine itself. |
| **Node.js** | **≥ 20** | Only if you build/run the MCP server (`mcp-server/`). See `mcp-server/package.json`. |

Optional CLIs (aws, gcloud, doctl, etc.) are used by collectors when you declare those platforms; they are not Python package dependencies.

Declared in [`pyproject.toml`](pyproject.toml) (`requires-python`).

## Quick start

```bash
# Validate catalog
python3 scripts/validate_normative_catalog.py

# Optional: fetch mirrors / refresh versions
python3 scripts/fetch_normative_sources.py
python3 scripts/check_normative_versions.py --update

# Demo audit run + report
python3 scripts/write_audit_artifact.py demo

# Inventory scan (identifiers only)
python3 skills/global-privacy-compliance-auditor/scripts/privacy_inventory.py \
  --root . --output /tmp/privacy-inventory.json

# Install skill once at user level (do NOT install into the audited app repo)
python3 scripts/install_skill.py --agent cursor          # or: vscode-copilot | claude-code | codex | windsurf
# Then open any target repo and ask for the audit; keep audit-runs/ in this engine clone

# MCP
cd mcp-server && npm install && npm run build

# Package ZIPs
python3 scripts/package_release.py
```

## Evaluation modes

Ask first (didactic prompts in the user’s language):

1. **jurisdiction** — local law modules  
2. **global_standards** — baseline four frameworks only  
3. **combined** — law + baseline (+ optional extras)

Missing country → GitHub issue template + optional standards mode. See `.github/ISSUE_TEMPLATE/suggest-jurisdiction-module.yml`.

## Skill location vs audit target

| Piece | Where |
|---|---|
| Skill install | **User scope (default)** — paths each vendor documents (see table below). Never into the audited app. |
| Registry / collectors / MCP / `audit-runs/` | This engine clone |
| App under review | Read-only target; no skill/install writes |

`python3 scripts/install_skill.py --agent <name>` writes into **all** documented dirs for that agent:

| `--agent` | User paths (default) | Project paths (advanced) |
|---|---|---|
| `cursor` | `~/.agents/skills`, `~/.cursor/skills` | `.agents/skills`, `.cursor/skills` |
| `vscode-copilot` | `~/.copilot/skills`, `~/.agents/skills` | `.github/skills` |
| `claude-code` | `~/.claude/skills` | `.claude/skills` |
| `codex` | `~/.agents/skills`, `~/.codex/skills` | `.agents/skills`, `.codex/skills` |
| `windsurf` | `~/.config/devin/skills`, `~/.agents/skills` | `.devin/skills`, `.agents/skills`, `.windsurf/skills` |

Details + MCP: `adapters/<agent>/`. `--scope project` only for this monorepo or an explicit local skill checkout.

### `install_skill.py` flags

| Flag | Default | Notes |
|---|---|---|
| `--agent` | *(required)* | `cursor`, `vscode-copilot`, `claude-code`, `codex`, `windsurf` |
| `--scope` | `user` | `user` or `project` |
| `--project-root` | `.` | Only with `--scope project` |
| `--force` | off | Overwrite if the skill folder already exists |
| `--ensure-gitignore` / `--no-ensure-gitignore` | on | Only with `--scope project` |

```bash
python3 scripts/install_skill.py --help
```

## Hard limits

- Read-only by default; production writes need per-change confirmation  
- Never read/echo/store secrets  
- Signals ≠ proof of processing; gaps ≠ automatic non-compliance  
- Orchestrator autonomous runtime is **spec only** in this starter  

## Docs

- [`docs/architecture-patterns.md`](docs/architecture-patterns.md)  
- [`docs/normative-corpus.md`](docs/normative-corpus.md)  
- [`docs/local-marketplace.md`](docs/local-marketplace.md)  
- Adapters under `adapters/*/`
