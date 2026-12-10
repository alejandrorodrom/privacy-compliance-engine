# Play: platform collect

1. For each declared platform, load `registry/platforms/<id>.json`.
2. Tell the user how to prepare access (hints only — no secret paste).
3. Run `python3 collectors/runner.py --platform <id> --out audit-runs/<run>/platforms/<id>`.
4. If `access_available=false`: ask renew; on decline keep `not_collected` and continue.
5. Never write tokens into artifacts.
