# <img src="logo.svg" alt="" width="36" height="36" align="top"> Plugin assets

Marketplace / plugin list icons for Cursor, Claude Code, Codex, and Agent Plugins. Also used in the root README hero.

| File | Size | Used as |
|---|---|---|
| `logo.svg` | 512×512 (1:1) | Cursor `logo`, Codex `logo` / `composerIcon`, Antigravity / Devin |
| `logo.png` | 512×512 (1:1) | Claude Code `icon`, fallback PNG |
| `screenshots/questionnaire.png` | 1280×720 | Codex listing — initial questionnaire (real prompt text) |
| `screenshots/compliance-report.png` | 1280×720 | Codex listing — `audit-runs/example-sanitized` report excerpt |

## Replace the mark

1. Drop your own **square 1:1** image here (prefer SVG; PNG 512×512 also fine).
2. Keep the filenames `logo.svg` and/or `logo.png`, **or** update the path in each `plugin.json`.
3. Use a solid/plate background so it stays legible at ~40×40 in the plugins list.
4. Reinstall / reload the plugin so clients pick up the new asset.

## Listing screenshots

`screenshots/` are **1280×720** listing captures rebuilt from the sanitized sample run and the skill’s real mode-selection prompt (not product-dashboard mocks):

```bash
python3 scripts/rebuild_sample_audit_run.py --clean
python3 scripts/render_listing_screenshots.py
```

Keep paths in `.codex-plugin/plugin.json` → `interface.screenshots` in sync. Do not put secrets or screenshots of private data in this folder.
