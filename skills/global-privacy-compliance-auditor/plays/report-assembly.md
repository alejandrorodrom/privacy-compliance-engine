# Play: report assembly

1. Ensure findings/remediations/changes indexes exist.
2. Run `python3 scripts/write_audit_artifact.py finalize --run-dir <dir>`.
3. Confirm presence of:
   - `report/compliance-report.md`
   - `report/compliance-report.json`
   - `report/compliance-report.es.md` (when user is Spanish)
   - `integrity/checksums.sha256`
4. Summarize counts to the user in their language with the investigation disclaimer.
