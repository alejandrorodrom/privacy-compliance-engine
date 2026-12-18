# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Demo run (`write_audit_artifact.py demo`) uses the real inventory + evaluate pipeline on `tests/fixtures/sample_repo`. Platform stubs stay `not_collected` and are never promoted to product `gap`.
- Security: validate/confine `platform_id`; disable audited-repo `node_modules/.bin` and `npx` by default (`--trust-repo-local-bin` opt-in); `guessed_names` scans LHS only; remove MCP `demo` action.
- Motor: `ssn` no longer matches `className`; retention `unknown` → `needs_manual`; VPS offline without inventory → `not_collected`; evaluate `--root` keeps JSON-only stdout; AWS AccessDenied → `tooling_incomplete`; Azure NSG sensitive ports; GCP ignore disabled/deny.
- Motor (`br-lgpd` only, zero effect on other modules): conditional LGPD rights (`tech_rights_portability`, `tech_rights_opposition_flags`) never auto-gap on generic `rights_tech_channel=false`; `children_digital_access` resolves NNA/ECA Digital applicability (`not_applicable` on explicit "no").
- Architecture: `privacy-audit/<run_id>/` in workflow spec; finding template default `needs_manual`; inventory role wording; `agents/` marked spec-only.

### Added

- `us-ccpa-cpra` (`research-v4-us-structure-coverage-2026-12-17`): aligned to the catalogue standard; 116 excerpts verified against Cal. Civ. Code Title 1.81.5 and 11 CCR (effective 2026-01-01); new `tech_automated_decisions` (`applies_from` 2027-01-01) and `tech_data_broker_drop` (`applies_from` 2026-08-01); canonical ISO 27701 ids; `stale_risk` raised to `medium`.
- Legislative watch: `dated_headings` entry kind for agency rulemaking pages; CPPA opt-out preference signal rulemaking (notice 2026-12-04) watched, not modelled as law.
- `br-lgpd`: 41 executable `BR-*` inspection checks (`scripts/br_inspection_fixture_lib.py`, `scripts/br_realistic_trees.py`, `scripts/run_br_inspection_fixtures.py`) wired into `inspection_runtime.py`; 123 synthetic cases plus 6 realistic multi-stack trees and a cross-check against CO/EC/MX trees. Derived scanner coverage is 41 partially_verified / 0 pending / 0 verified; `review_status` stays unverified.
- `uy-privacy` (`research-v8-uy-fixtures-coverage-2026-12-17`): 39 executable `UY-*` inspection checks (`scripts/uy_inspection_fixture_lib.py`, `scripts/uy_realistic_trees.py`, `scripts/run_uy_inspection_fixtures.py`) wired into `inspection_runtime.py`. They include 117 synthetic cases plus 6 realistic trees. Fifteen checks are signal-only and never `fail`. Coverage needs independent confirmation on CO/EC/MX/BR trees. Derived scanner coverage is 25 partially_verified / 14 pending / 0 verified; `review_status` stays unverified.
- Legislative watch: `deadline` entry kind. It is never fetched, and from `due_date` it exits 3 until a human sets `status: reviewed`. It watches the Res. URCDP 24/026 six-month adaptation term (2027-05-18). `--today` overrides the date for testing.
- `ec-lopdp`: 41 executable `EC-*` inspection checks (`scripts/ec_inspection_fixture_lib.py`, `scripts/ec_realistic_trees.py`, `scripts/run_ec_inspection_fixtures.py`) wired into `inspection_runtime.py`; 123 synthetic cases plus realistic good/bad/neutral/mixed trees and a cross-check against the CO/MX trees. Derived scanner coverage is 40 partially_verified / 1 pending (`EC-GEOLOC-001`, review ceiling); `review_status` stays unverified.
- Committed sanitized example under `audit-runs/example-sanitized/` (rebuild with `scripts/rebuild_sample_audit_run.py`).
- Listing screenshots regenerated from that sample + real questionnaire prompt text (`scripts/render_listing_screenshots.py`).
- Reports/manifest expose catalog `review_status` (unverified); pe-lpdp D.S. 016-2024-JUS dates; OWNER URL fixed; landing checklist.
- GitHub Release `v1.0.0` skill/plugin/starter zip assets.

## [1.0.0] — 2026-12-12

### Added

- First public release of **Global Privacy Compliance Auditor** as a portable agent skill/plugin.
- Multi-agent packaging: Cursor / Grok Build, VS Code Copilot, Claude Code, Codex, Gemini CLI, Windsurf/Devin, OpenCode, Antigravity.
- Bundled local MCP (`privacy-compliance`) over the Python engine (stdio).
- Jurisdiction and framework registry modules with progressive disclosure.
- Platform collectors and mandatory MCP deepen gate after access.
- Installer (`scripts/install_skill.py`) and release packaging (`scripts/package_release.py`).
- Product pages for marketplace listings (homepage, privacy, terms, support).
- CONTRIBUTING (EN/ES) + PR template: how to open PRs, when to touch `CHANGELOG.md`, and how release version bumps auto-tag on `main`.

### Fixed

- Release tag workflow: set git identity before annotated `git tag -a` (exit 128), and allow `workflow_dispatch` recovery when a version tag was never created.

### Notes

- Not legal advice. Does not issue ISO, SOC, STAR, or similar certificates.
- Audit artifacts are written under `privacy-audit/` in the **audited** repository.

## [0.1.0] — 2026

### Added

- Initial scaffold: skill, registry, collectors, evaluation scripts, and adapter manifests.
