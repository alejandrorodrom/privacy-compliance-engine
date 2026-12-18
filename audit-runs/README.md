# Sample audit runs

Local scratch runs stay gitignored. The only committed example is:

| Path | Purpose |
|---|---|
| [`example-sanitized/`](example-sanitized/) | Reproducible, anonymized output from `tests/fixtures/sample_repo` |

## Rebuild

```bash
python3 scripts/rebuild_sample_audit_run.py --clean
python3 scripts/render_listing_screenshots.py   # optional: refresh assets/screenshots/
```

Same pipeline as `python3 scripts/write_audit_artifact.py demo`.

## Reading the example

- **Not legal advice.** Catalog jurisdiction/framework entries are marked `review_status: unverified`. Treat modules as investigation aids; verify any cited legal article against the official text before publishing.
- Product `gap` / `fail` come only from strong deterministic rules (e.g. tracking signals without consent evidence in the fixture). Statuses such as `not_collected`, `needs_manual`, `skipped_by_user`, and `tooling_incomplete` are **not** product gaps.
- Platform stubs under `platforms/cloudflare/` stay `not_collected` on purpose (no live session in the sample).
- Fixture code uses synthetic identifiers (`REDACTED_PLACEHOLDER_NOT_A_REAL_SECRET`); never paste real secrets into committed runs.
