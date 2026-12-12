# MCP deepen (after `access_ok`) — heuristic, any vendor

**Hard rule:** `access_ok` / whoami / account probe is the door, not coverage. Applies to **mapped and unmapped** platforms alike. The registry is a shortcut; absence from `registry/platforms/` does **not** skip deepen.

If a matching MCP/plugin/CLI is already in the agent session (or the user just connected one), deepen before closing the platform block. Leaving thin `whoami` / `tooling_incomplete` while a connector is authenticated is an **orchestration failure**.

Do **not** invent a Python collector for unknown vendors — use ad-hoc evidence under `platforms/adhoc-<slug>/`.

## Artifact (every `access_ok` platform)

Persist redacted evidence:

- Mapped: `platforms/<id>/mcp-deepen.json`
- Unmapped: `platforms/adhoc-<slug>/mcp-deepen.json`

```json
{
  "platform_id": "cloudflare|null",
  "platform_label": "SomePaaS",
  "adhoc_slug": "somepaas",
  "connector": "plugin-… or mcp namespace or cli name",
  "connector_kind": "mcp|plugin|cli|none",
  "discovery": "registry|session_match|official_search|user_named",
  "status": "deepened|connector_missing|skipped_by_user",
  "checks_covered": ["…"],
  "notes": "short redacted leads only"
}
```

- `deepened` — depth written; may upgrade thin collector statuses.
- `connector_missing` — no usable MCP/plugin/CLI after heuristic search; explicit (still not product `gap`).
- `skipped_by_user` — user chose option 3.

## Heuristic discovery (unmapped or thin catalog)

Same order as `references/access-connectors.md`:

1. **Session match** — list MCP namespaces / plugins already loaded; match by vendor name, product name, or known endpoint (fuzzy OK: “CF”→Cloudflare, “DO”→DigitalOcean, brand substrings).
2. **Registry shortcut** — if `mapped_id` exists, use `access_options` (mcp → plugin → cli).
3. **Official search** — `"{vendor} official MCP"`, marketplace plugin, then session CLI probe.
4. **Ad-hoc only** — no invented `collectors/<vendor>.py`. Write under `platforms/adhoc-<slug>/`.

If several connectors match, prefer: official vendor MCP/plugin → verified marketplace → read-only CLI. Never paste secrets.

## What to gather (generic privacy leads)

Whatever the connector exposes, prefer read-only inventory of:

1. Account / project / membership posture  
2. Encryption / TLS / HTTPS at the edge or load balancer  
3. Logging / audit / retention signals  
4. Network / WAF / access-control posture  
5. Data surfaces (DBs, object storage, functions, queues)  
6. Region / residency hints  

Map into findings with honest statuses. Stack heuristics still apply (`not_applicable` / `needs_manual` when a control does not fit — never invent product `gap` because the vendor is “not in the registry”).

## Known recipes (examples — not an exclusive list)

### Cloudflare (`plugin-cloudflare-cloudflare` / CF MCP)

After wrangler/`access_ok`: `whoami` → zone TLS/HTTPS → WAF/Access → logging → bot/security → zones/regions. Prefer read-only `search`/`execute`.

### DigitalOcean (`plugin-digitalocean-digitalocean` / DO MCP)

After `doctl`/`access_ok`: `find_tools` → `retrieve_schema` → `invoke_tool` for account, apps/DBs/droplets, firewalls, backups, regions. Confirm App Platform vs droplet stack before treating droplet controls as gaps.

### Any other vendor

No recipe in this file → still run the **heuristic discovery** above. Document what you tried in `mcp-deepen.json` (`discovery`, `connector`, `notes`). Partial depth beats silent whoami.

## Gate checklist (every platform with `access_ok`)

1. Heuristic: is a matching MCP/plugin/CLI in session or discoverable?
2. **Yes** → deepen; write `mcp-deepen.json` with `status: deepened` (or `connector_missing` if calls refuse).
3. **No** → write `mcp-deepen.json` with `status: connector_missing` + what you searched — keep `tooling_incomplete` / `needs_manual`; still not product `gap`.
4. Never close a run semi-blind on a platform while its connector was authenticated and unused — mapped or ad-hoc.
