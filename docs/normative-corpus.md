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
- Optional `out_of_scope_reminders[]` lists organizational/physical/admin topics to surface at **report close** as follow-ups — not as findings.
- `scripts/write_audit_artifact.py finalize` merges those reminders into `compliance-report.json` / `.md`.
- `scripts/_bootstrap_registry.py` **must not overwrite** curated modules (`CURATED_TECH_SCOPE_MODULES`).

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
| Schema | Required fields present |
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
