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

# Install skill for Copilot or Windsurf
python3 scripts/install_skill.py --agent vscode-copilot --scope project --project-root .
python3 scripts/install_skill.py --agent windsurf --scope project --project-root .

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
