# Signal categories

| Category | Meaning |
|---|---|
| `pii_field` | Identifier names that often denote personal data fields |
| `auth` | Auth/secret-related identifiers (names only) |
| `tracking` | Analytics/tracking library signals |
| `storage` | Client/server storage APIs |
| `transfer` | Outbound HTTP / transfer-related signals |
| `consent` | Consent/CMP related identifiers |
| `logging` | Logging APIs that may leak data |
| `crypto` | Cryptography-related identifiers |
| `special_category` | Health/biometric/genetic/religion/ethnicity/union/criminal-record identifiers (e.g. GDPR art. 9/10). Bare `health` is excluded so health checks/probes do not match |
| `automated_decision` | Scoring/auto-approve/eligibility/underwriting identifiers (e.g. GDPR art. 22). Bare `profiling` is excluded so performance profilers do not match |
| `minor_age` | Age gate, parental/guardian consent and child-account identifiers |
| `privacy_notice` | References to a privacy policy/notice/statement (EN/ES/PT) |
| `incident` | Breach/incident register, notification and on-call tooling identifiers |

The last five categories only hook obligations in `evaluate_obligations` as `signal_lead` drafts; they never create a gap on their own. A `special_category` hit raises the draft priority like `pii_field`.

Never include source snippets or literal secret values in outputs.

Signals are **leads for investigation**, not proof that personal data is processed and not a compliance verdict.

---

## Derived / vendor / build noise policy

`privacy_inventory.py` skips paths that are usually third-party, build output, or machine-generated copies of a contract. Live lists appear in the inventory JSON `exclusions` object; they will never cover every toolchain.

### Classes of noise

| Class | Typical paths (non-exhaustive) |
|---|---|
| Dependencies | `node_modules/`, `bower_components/`, `vendor/`, `Pods/`, Carthage, `.pub-cache/` |
| Build / framework output | `dist/`, `build/`, `out/`, `.next/`, `.nuxt/`, `.svelte-kit/`, `.output/`, `target/`, `.gradle/`, `.dart_tool/` |
| Generated stubs | `gen/`, `generated/`, `__generated__/`, `*.gen.go`, `*.pb.go`, `*_pb2.py`, `*_pb2_grpc.py`, `.g.dart`, `.freezed.dart`, OpenAPI-generator trees |
| Secrets / binaries / media | `.env*`, keystores, images, archives (never values) |

Prefer owned application code, source-of-truth contracts (OpenAPI, `.proto`, GraphQL, DB/schema, migrations), and platform collectors.

### When the default skip is OK

Keep the skip when at least one holds:

1. A maintained source of truth exists in-repo (spec, schema, hand-written handlers, app UI).
2. The skipped tree is clearly third-party or a pure stub of that contract, and owned code remains scannable.
3. `by_category` already lights up from owned paths (`app/`, `src/`, `internal/`, first-party packages).

Cite owned or spec paths in findings.

### When you must not rely on the skip alone

Supplement or override when any holds:

1. The only in-tree contract or relevant behavior lives under skipped paths.
2. Generated or vendored code carries real behavior (auth, logging, redaction, storage, consent)—not dumb DTOs.
3. Inventory looks unrealistically empty for an app that clearly has APIs, auth, or PII fields.
4. Unusual layout (generated SDK without a `gen` name segment; deploy artifact as sole tree).
5. The user states that the skipped tree is what they maintain and ship.

Then sample those paths (names/paths only), inventory the upstream spec, ask where maintained code/schema lives, and record `needs_manual` or a lead. Never close as pass because noise paths were skipped.

### Decision (any technology)

```
Is this path (A) third-party dependency, (B) build output, or (C) generated stub of a contract?
  Yes, and equivalent owned code/spec exists → SKIP; cite the owned/spec origin.
  Yes, and no owned origin is visible → do not close clean; inspect / ask / needs_manual.
  No (team-maintained code or schema) → always inventory.
```

### Hard rules

- Skipping reduces noise, not legal scope. Empty after skip ≠ “no personal data” ≠ pass.
- Do not open product `fail`/`gap` solely from identifier echoes inside dependencies or dumb stubs.
- Do not hide a real gap behind the exclusion list; state coverage limits in the report when unsure.
- If a recurring derived path is missing from defaults, note it under `code/` and optionally propose a catalog/scanner update—still apply the decision above.
- Use `by_category` for triage; expand raw `signals` when mapping a specific obligation.
