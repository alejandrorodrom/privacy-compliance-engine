# Contributing

Thanks for helping improve the **Global Privacy Compliance Auditor** engine.

[Español](./CONTRIBUTING.es.md)

This repo is an engineering scaffold (skill + registry + collectors). It is **not**
legal advice or certification.

## Development setup

```bash
git clone https://github.com/alejandrorodrom/privacy-compliance-engine.git
cd privacy-compliance-engine
python3 -m pip install 'jsonschema>=4.18'
python3 -m unittest discover -s tests -v
python3 scripts/validate_normative_catalog.py
```

Requirements: **Python ≥ 3.10** (audit runtime is stdlib-only; catalog validation needs `jsonschema`). **Node.js ≥ 20** only if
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

1. Fork (or branch from `main`) and make your changes.
2. Open a pull request against `main` using the PR template.
3. Keep the PR focused; prefer small, reviewable diffs.
4. Run the local checks below before requesting review.

Required local checks:

1. `python3 -m unittest discover -s tests -v`
2. `python3 scripts/validate_normative_catalog.py` when touching `registry/`
3. MCP build when touching `mcp-server/`
4. Never commit secret **values**; tests must assert names / patterns only

Most PRs should **not** bump the product version. Document user-visible changes under
`## [Unreleased]` in `CHANGELOG.md` when helpful. Maintainers cut a release PR when
it is time to publish.

## Releases (version + changelog)

Publishing a new product version is a deliberate release PR (or commit) on `main`.

When that happens, update **all** of the following in the same change:

1. **`CHANGELOG.md`** — add a section `## [X.Y.Z] — YYYY-MM-DD` with only the notes
   for that release (Keep a Changelog). Move items out of `[Unreleased]` if present.
2. **Canonical version** — `pyproject.toml` → `[project].version = "X.Y.Z"`.
3. **Keep these in sync** with the same `X.Y.Z`:
   - `plugin.json`
   - `.cursor-plugin/plugin.json`
   - `.claude-plugin/plugin.json`
   - `.codex-plugin/plugin.json`
   - `.antigravity-plugin/plugin.json`
   - `.devin-plugin/plugin.json`
   - `gemini-extension.json`
   - `mcp-server/package.json` (rebuild `mcp-server` so `dist/` matches)
   - `scripts/package_release.py` (`VERSION`)
   - `scripts/install_skill.py` (`VERSION`)
   - marketplace / agent manifests that embed `"version"` (e.g. `.cursor-plugin/marketplace.json`)

Quick consistency check (same helper CI uses for tagging):

```bash
python3 -c "from scripts.detect_release_tag import version_at, check_sync; v=version_at(None); print(v, check_sync(v))"
```

After the release lands on `main`, workflow **Release tag** creates annotated tag
`vX.Y.Z` and a GitHub Release. The tag message and release notes are **only** that
version’s `CHANGELOG.md` section. Requirements for the auto-tag:

- `pyproject.toml` version changed vs the previous commit
- `CHANGELOG.md` changed in the same push and contains `## [X.Y.Z]`
- synced version files above all match

Do **not** create release tags by hand unless the workflow cannot run.

## Community

- [Code of Conduct](./CODE_OF_CONDUCT.md)
- [Security policy](./SECURITY.md)
- [Suggest a jurisdiction module](https://github.com/alejandrorodrom/privacy-compliance-engine/issues/new?template=suggest-jurisdiction-module.yml)
