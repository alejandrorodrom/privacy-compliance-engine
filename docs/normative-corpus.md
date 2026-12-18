# Normative corpus

Research backlog of privacy laws and voluntary standards. Every catalog entry ships as `review_status: unverified`.

## What “having the corpus” means

- Structured modules with obligations, citations, applicability, and mappings to ISO/NIST/ASVS controls.
- Local mirrors only when `redistribution: mirror_ok`.
- Paywalled / restricted texts stay `link_only` (metadata + official URL only).

## Tech-scope jurisdiction modules (PE / AR pattern)

Some jurisdiction modules are curated for **technical investigation** only (code, APIs, databases, infra, cloud):

- `registry/jurisdictions/pe-lpdp.json`
- `registry/jurisdictions/ar-pdpa.json`
- `registry/jurisdictions/co-1581.json`
- `registry/jurisdictions/mx-lfpdppp.json`
- `registry/jurisdictions/ec-lopdp.json`
- `registry/jurisdictions/br-lgpd.json`
- `registry/jurisdictions/cl-privacy.json`
- `registry/jurisdictions/eu-gdpr.json`
- `registry/jurisdictions/us-ccpa-cpra.json`
- `registry/jurisdictions/uk-gdpr.json`
- `registry/jurisdictions/uy-privacy.json`
- `registry/jurisdictions/ca-pipeda.json`

Conventions:

- Obligations use `evidence_kinds` of `code` / `application` / `infrastructure` (not process-only).
- `applicability` states what is in/out of engine scope.
- Optional `out_of_scope_reminders[]` lists organizational/physical/admin topics as follow-ups — not as findings. Jurisdiction reminders surface on the **run-root** report; framework reminders stay under `frameworks/framework-<id>.*`.
- `scripts/write_audit_artifact.py finalize` merges those reminders into run-root `compliance-report.json` / `.md` (en) / `.es.md` (es). For other chat languages the agent adds `compliance-report.<locale>.md` per `plays/report-assembly.md`.
- `scripts/_bootstrap_registry.py` **must not overwrite** curated modules (`CURATED_TECH_SCOPE_MODULES`).
- Structural shape of these modules is [`schemas/jurisdiction-module.schema.json`](../schemas/jurisdiction-module.schema.json), documented in [`docs/jurisdiction-catalogue-standard.md`](jurisdiction-catalogue-standard.md). `scripts/validate_normative_catalog.py` loads that schema plus the cross-array invariants. It needs `jsonschema` (`pip install 'jsonschema>=4.18'`).

## Tech-scope framework modules (certification readiness)

Frameworks are **guidance**, never issued certificates. Curated frameworks add dense `tech_checks[]` and `report_mode: point_by_point`:

- `registry/frameworks/iso27701.json`
- `registry/frameworks/iso27001.json`
- `registry/frameworks/asvs.json`
- `registry/frameworks/nist-pf.json`
- `registry/frameworks/soc2-tsc.json`
- `registry/frameworks/nist-csf.json`
- `registry/frameworks/cis-controls.json`
- `registry/frameworks/csa-ccm.json`
- `registry/frameworks/csa-caiq.json`
- `registry/frameworks/iso42001.json`
- `registry/frameworks/iso29134.json`
- `registry/frameworks/oecd-privacy.json`
- `registry/frameworks/iapp-info.json`

Conventions:

- `tech_checks` are granular engineering verification points (more specific than jurisdiction obligations).
- On `finalize`, emit `frameworks/framework-<id>.md` + `.json`. Default `framework_report_mode: touched` lists mapped checks (+ top gaps); `full` lists every check (`pass` / `fail` / `gap` / `not_evaluated`).
- Paid standards stay `link_only` — do not paste copyrighted ISO/AICPA text; cite and verify officially.
- Bootstrap must not overwrite curated frameworks (`CURATED_TECH_SCOPE_FRAMEWORKS`).
- **Latest corpus ≠ certified compliance.** This engine does not issue ISO/SOC/STAR certificates.

## Refresh to latest

```bash
python3 scripts/fetch_normative_sources.py
python3 scripts/check_normative_versions.py --update
python3 scripts/validate_normative_catalog.py
```

- **Latest corpus ≠ certified compliance.** Updating mirrors does not issue ISO/SOC/STAR certificates.
- Promotion to `verified` is **manual only** (human checklist: currency, applicability, citation accuracy).

## Validation layers (technical, not legal)

| Layer | Check |
|---|---|
| Schema | Jurisdiction modules: `schemas/jurisdiction-module.schema.json` plus cross-array invariants. Frameworks: operational field checks |
| Source integrity | Canonical URL; mirror checksum or `skipped_link_only` |
| Binding vs guidance | Frameworks not marked as binding law |
| Disclaimer | `unverified` disclaimer present |
| Requirements | `obligations[]` or explicit backlog flag |

Cloud note: run the same CLI as a **batch job** (CI cron / CodeBuild / external container). Do not put heavy fetch inside short serverless request handlers.

## Human promotion checklist

1. Official source still current.
2. Obligations cite article/section correctly.
3. Applicability thresholds noted where the source states them.
4. Binding/guidance separation correct.
5. Only then set `review_status: verified` with reviewer + date in the module.
