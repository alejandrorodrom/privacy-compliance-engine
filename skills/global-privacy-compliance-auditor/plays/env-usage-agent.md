# Play: env usage agent follow-up

Use when a platform secrets/env hygiene check returns `gap` with
`agent_followup.required=true` or `unrecognized_env_candidates`.

1. Read the check artifact under `privacy-audit/<run>/platforms/<id>/checks/*secrets*` (or `*keys*`) in the **audited repo**.
2. For each `unrecognized_env_candidates[]` entry, open `path` at `line`.
3. Identify the framework/API that reads configuration/env.
4. Extract **names only** (never values). Update the finding / write a short note artifact.
5. Classify exposure: server-only vs client bundle prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, …).
6. If the API is missing from `collectors/env_usage.py` `_NAME_PATTERNS`, propose a regex that captures **only the name** (group 1) and record it in the audit notes for a later catalog PR.
7. Do **not** run CLI dumps that print values (`env:list`, `variables`, `GetSecretValue`, `functions:config:get`).
