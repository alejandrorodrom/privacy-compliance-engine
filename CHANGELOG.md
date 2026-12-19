# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `eu-gdpr` obligation summaries (the single `summary` field the English report uses as the finding title) are now in English. Out-of-scope reminders stay bilingual (`title_en` / `title_es`). The sanitized example run and `assets/screenshots/compliance-report.png` were regenerated.

## [1.1.0] — 2026-12-18

Minor release: executable inspection checks for ten jurisdictions, a formal catalogue standard, legislative watch, a security-hardened collector/MCP layer, and a committed sanitized example run. No breaking changes to the skill, MCP tool names or report layout.

### Added

- **Executable inspection checks (10 jurisdictions, 455 checks).** `inspection_runtime.py` runs each module's `inspection_checks` against the audited code and is wired into `evaluate_obligations.py` (including comparison with the previous run). Each jurisdiction ships a detector library (`scripts/<cc>_inspection_fixture_lib.py`), a runner (`scripts/run_<cc>_inspection_fixtures.py`) and tests. `br`, `co`, `ec`, `mx` and `uy` also ship realistic multi-stack trees (`scripts/<cc>_realistic_trees.py`) used to cross-check detectors. Derived scanner coverage (`review_status` stays `unverified` everywhere):

  | Module | Checks | partially_verified | pending |
  |---|---:|---:|---:|
  | `ar-pdpa` | 63 | 39 | 21 |
  | `br-lgpd` | 41 | 41 | 0 |
  | `ca-pipeda` | 41 | 29 | 12 |
  | `cl-privacy` | 78 | 52 | 26 |
  | `co-1581` | 34 | 34 | 0 |
  | `ec-lopdp` | 41 | 40 | 1 |
  | `eu-gdpr` | 41 | 30 | 11 |
  | `mx-lfpdppp` | 35 | 32 | 3 |
  | `uk-gdpr` | 42 | 30 | 12 |
  | `uy-privacy` | 39 | 25 | 14 |

  Notes: `ar-pdpa` has 63 checks for 60 obligations and `ec-lopdp` keeps `EC-GEOLOC-001` pending as a review ceiling. Signal-only checks (e.g. 15 in `uy-privacy`) never produce `fail`. Coverage claims still need independent confirmation on additional trees.
- **Catalogue standard.** New `docs/jurisdiction-catalogue-standard.md` and a much stricter `schemas/jurisdiction-module.schema.json`; `scripts/validate_normative_catalog.py` now loads the schema and enforces cross-field invariants (requires `jsonschema`, installed in CI). Review notes in `docs/jurisdiction-validation-2026-12.md`.
- **Modules aligned to the standard** (structure, counts, evidence ids, runtime hooks) across `ar-pdpa`, `br-lgpd`, `ca-pipeda`, `cl-privacy`, `co-1581`, `ec-lopdp`, `eu-gdpr`, `mx-lfpdppp`, `pe-lpdp`, `uk-gdpr`, `us-ccpa-cpra` and `uy-privacy`, plus the ISO 27701 and NIST PF framework files.
- `us-ccpa-cpra` (`research-v4-us-structure-coverage-2026-12-17`): 116 excerpts verified against Cal. Civ. Code Title 1.81.5 and 11 CCR (effective 2026-01-01); new `tech_automated_decisions` (`applies_from` 2027-01-01) and `tech_data_broker_drop` (`applies_from` 2026-08-01); canonical ISO 27701 ids; `stale_risk` raised to `medium`. No inspection checks yet.
- `uy-privacy`: normative update (Res. URCDP 23/026 and 24/026, Ley 20.212, Dec. 66/025) with `manual_check` watches on pending bills.
- `ec-lopdp`: SPDP resolutions 2025-0003/0041 incorporated; zero pending evidence items.
- **Legislative watch** (`registry/sources/legislative-watch.json`, `scripts/check_legislative_watch.py`, weekly workflow `legislative-watch.yml`). Six entries across five kinds: EU OEIL procedure (Digital Omnibus 2025/0360(COD)), `official_list_row` (MX LFPDPPP Reglamento 2025), `dated_headings` (CPPA opt-out preference signal rulemaking, watched but not modelled as law), `manual_check` (Uruguay bills; the official site refuses automated clients) and `deadline` (Res. URCDP 24/026 six-month adaptation term, 2027-05-18; exits 3 from `due_date` until a human sets `status: reviewed`; `--today` overrides the date for tests).
- **Engine signals.** New inventory/evaluate categories `special_category`, `automated_decision`, `minor_age`, `privacy_notice` and `incident`, with Spanish and Portuguese hints for rights/retention controls (ARCO, oposición, cancelación, supresión, aviso de privacidad). A hint only prevents a deterministic gap; it never yields `pass`.
- Reports and manifest expose the catalog `review_status` summary (modules remain `unverified`).
- Committed sanitized example run under `audit-runs/example-sanitized/` (rebuild with `scripts/rebuild_sample_audit_run.py`) and listing screenshots regenerated from it plus the real questionnaire prompt text (`scripts/render_listing_screenshots.py`).
- `docs/landing-checklist.md` for the product page.
- `.github/workflows/legislative-watch.yml`; CI now installs `jsonschema` before catalog validation.

### Changed

- Installer and release packaging now bundle `inspection_runtime.py` and every `*_inspection_fixture_lib.py`, so executable checks also work from an installed skill and from the release ZIPs.
- `pe-lpdp`: D.S. 016-2024-JUS dates corrected; 50 inspection checks are still `specification_only` (not executable).
- `agents/` stays spec-only; workflow spec writes to `privacy-audit/<run_id>/`; finding template defaults to `needs_manual`; inventory role wording clarified.

### Security

- Platform ids are validated and confined to `registry/platforms/<id>.json` in both the Python collectors and the MCP server (no path traversal); invalid ids return `invalid_platform_id`.
- Audited-repo `node_modules/.bin` is no longer executed and `npx` is disabled by default; probes never download via `npx`. Opt in with `--trust-repo-local-bin` (CLI) or `trust_repo_local_bin` (MCP) only for repositories you trust.
- `guessed_names` in env-usage scans the left-hand side only, so values are never read.
- MCP `demo` action removed.

### Fixed

- Demo run (`write_audit_artifact.py demo`) uses the real inventory + evaluate pipeline on `tests/fixtures/sample_repo`. Platform stubs stay `not_collected` and are never promoted to product `gap`.
- `ssn` no longer matches `className`; bare "health" and "profiling" no longer trigger special-category/ADM signals; retention `unknown` resolves to `needs_manual`; VPS offline without inventory is `not_collected`; evaluate `--root` keeps JSON-only stdout; AWS AccessDenied is `tooling_incomplete`; Azure NSG sensitive ports; GCP ignores disabled/deny rules.
- `br-lgpd` only: conditional LGPD rights (`tech_rights_portability`, `tech_rights_opposition_flags`) never auto-gap on a generic `rights_tech_channel=false`; `children_digital_access` resolves NNA/ECA Digital applicability (`not_applicable` on an explicit "no").

### Notes

- Not legal advice. Does not issue ISO, SOC, STAR or similar certificates. Every catalog module is still `review_status: unverified`.
- Missing evidence, `tooling_incomplete`, `needs_manual`, `not_collected` and `skipped_by_user` are never product gaps.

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
