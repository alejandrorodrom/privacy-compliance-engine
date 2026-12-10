# Normative corpus

Research backlog of privacy laws and voluntary standards. Every catalog entry ships as `review_status: unverified`.

## What “having the corpus” means

- Structured modules with obligations, citations, applicability, and mappings to ISO/NIST/ASVS controls.
- Local mirrors only when `redistribution: mirror_ok`.
- Paywalled / restricted texts stay `link_only` (metadata + official URL only).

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
