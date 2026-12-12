# Finding connectors when the registry has no (or thin) options

Same UX as a catalog row: propose setup links, prefer **read-only**, never paste secrets.

## Search order (prefer official)

1. `"{vendor} official MCP server"` / Model Context Protocol docs on the vendor site  
2. Marketplace plugin for this IDE (Cursor / Claude / VS Code) verified by the vendor  
3. Official CLI with a session probe (`whoami` / `account get` / `status`)  
4. Library/SDK **only** if documented for read-only inventory and you will not load secret values into chat  

Prefer: **vendor official** > verified marketplace > CLI session > library.

## What to show the user

- Human platform name  
- 1–3 options: title + setup URL + short hint (RO flag if any)  
- Warning if the MCP can mutate resources  
- Numbered: connect / I already did — retry / skip  

## After they connect

- Re-run a light probe (CLI and/or MCP).  
- On success: deepen with the connector (not probe-only) per `plays/access-prep.md` and `references/mcp-deepen.md` (heuristic: same gate for unmapped vendors).  
- Persist ad-hoc row in `access-prep.json` with `mapped_id: null` if not in registry; write `platforms/adhoc-<slug>/mcp-deepen.json`.  
- Do **not** invent a jurisdiction module or a Python collector just to proceed.
