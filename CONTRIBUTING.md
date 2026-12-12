# Contributing

This repo is an engineering scaffold (skill + registry + collectors). It is **not** legal advice or certification.

## Code comments (Python / TypeScript)

Follow [PEP 8](https://peps.python.org/pep-0008/) comments and [PEP 257](https://peps.python.org/pep-0257/) docstrings. Prefer Google-style intent: explain **why**, not **what**.

| Do | Don't |
|---|---|
| Document non-obvious constraints (e.g. never read secret values) | Narrate obvious code (`# increment i`) |
| Use complete sentences; capitalize the first word; end with a period when it is a full sentence | Leave cryptic fragments (`# older/alternate`) |
| Write comments in **English** (shared codebase) | Mix languages in code comments |
| Put public behavior in **docstrings** | Duplicate the docstring as a `#` comment above the function |
| Use `# --- Section ---` only for long catalogs (e.g. pattern lists) | Comment every language/block when the identifier already names it |
| Keep policy / security rationale next to the rule | Leave dead `pass` / commented-out code |

Inline comments: at least two spaces before `#`, then one space. Use sparingly.

User-facing prompts and reports follow the **chat language** (see `AGENTS.md`). That rule does not apply to source comments.

## Registry JSON

JSON has **no comments**. Do not invent `_comment` keys.

- Put human-facing text in schema fields (`display_name`, `summary_*`, `out_of_scope_reminders`, etc.).
- Put engineering rationale in Python collectors/scripts, or in `docs/`, not as ad-hoc JSON noise.
- A `note` / disclaimer field is fine when the schema or report payload already expects it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Engine scripts stay **stdlib-only** (`requires-python >= 3.10`). MCP deps live under `mcp-server/`.
