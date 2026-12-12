## Summary

Briefly describe what this PR changes and why.

## Test plan

- [ ] `python3 -m unittest discover -s tests -v`
- [ ] `python3 scripts/validate_normative_catalog.py` (when registry / catalog changed)
- [ ] `cd mcp-server && npm ci && npm run build` (when MCP / TypeScript changed)
- [ ] Updated `README.md` and `README.es.md` when user-facing behavior changed
- [ ] Added or updated unit coverage when behavior changed
- [ ] Confirmed no secret **values** are read, logged, or asserted in tests

## Notes

Anything reviewers should know (breaking changes, follow-ups, new jurisdiction/framework modules).
