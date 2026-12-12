# Contributing

Thanks for helping improve the **Global Privacy Compliance Auditor** engine.

[Español](./CONTRIBUTING.es.md)

This repo is an engineering scaffold (skill + registry + collectors). It is **not**
legal advice or certification.

## Development setup

```bash
git clone https://github.com/alejandrorodrom/privacy-compliance-engine.git
cd privacy-compliance-engine
python3 -m unittest discover -s tests -v
python3 scripts/validate_normative_catalog.py
```

Requirements: **Python ≥ 3.10** (engine is stdlib-only). **Node.js ≥ 20** only if
you build the optional MCP server under `mcp-server/`.

```bash
cd mcp-server && npm ci && npm run build
```

Install into an agent environment with `python3 scripts/install_skill.py` — do
**not** copy the skill into the product under audit.

## Scripts

| Command | Purpose |
|---------|---------|
| `python3 -m unittest discover -s tests -v` | Unit tests |
| `python3 scripts/validate_normative_catalog.py` | Validate jurisdiction / framework catalog |
| `python3 scripts/check_normative_versions.py` | Normative version drift checks |
| `python3 scripts/install_skill.py` | Install / update the skill into an agent |
| `python3 scripts/package_release.py` | Build release ZIPs |
| `python3 scripts/suggest_platforms.py --root <app>` | Suggest platforms from repo signals |
| `cd mcp-server && npm ci && npm run build` | Build MCP (also done by `install_skill.py`) |
| `python3 scripts/install_skill.py --agent all --update` | Install skill + MCP wiring for all agents |

CI runs catalog validation, unit tests, MCP build, npm audit (MCP), and CodeQL
(Python + JavaScript/TypeScript).

## Coding standards

### Code comments (Python / TypeScript)

Follow [PEP 8](https://peps.python.org/pep-0008/) comments and [PEP 257](https://peps.python.org/pep-0257/) docstrings. Prefer Google-style intent: explain **why**, not **what**.

| Do | Don't |
|---|---|
| Document non-obvious constraints (e.g. never read secret values) | Narrate obvious code (`# increment i`) |
| Use complete sentences; capitalize the first word; end with a period when it is a full sentence | Leave cryptic fragments (`# older/alternate`) |
| Write comments in **English** (shared codebase) | Mix languages in code comments |
| Put public behavior in **docstrings** | Duplicate the docstring as a `#` comment above the function |
| Use `# --- Section ---` only for long catalogs (e.g. pattern lists) | Comment every language/block when the identifier already names it |
| Keep policy / security rationale next to the rule | Leave dead `pass` / commented-out code |

Inline comments: at least two spaces before `#`, then one space. Use sparingly.

User-facing prompts and reports follow the **chat language** (see `AGENTS.md`). That rule does not apply to source comments.

### Registry JSON

JSON has **no comments**. Do not invent `_comment` keys.

- Put human-facing text in schema fields (`display_name`, `summary_*`, `out_of_scope_reminders`, etc.).
- Put engineering rationale in Python collectors/scripts, or in `docs/`, not as ad-hoc JSON noise.
- A `note` / disclaimer field is fine when the schema or report payload already expects it.

## Pull requests

Use the PR template. Required local checks before review:

1. `python3 -m unittest discover -s tests -v`
2. `python3 scripts/validate_normative_catalog.py` when touching `registry/`
3. MCP build when touching `mcp-server/`
4. Never commit secret **values**; tests must assert names / patterns only

## Community

- [Code of Conduct](./CODE_OF_CONDUCT.md)
- [Security policy](./SECURITY.md)
- [Suggest a jurisdiction module](https://github.com/alejandrorodrom/privacy-compliance-engine/issues/new?template=suggest-jurisdiction-module.yml)
