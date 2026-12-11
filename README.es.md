# Auditor global de privacidad / cumplimiento (starter)

Scaffold de ingeniería para **investigar** privacidad y cumplimiento en un repositorio y en plataformas que declares. Un solo skill portable + módulos de datos (leyes, estándares, plataformas). **No es asesoría legal. No es certificación ISO/SOC/STAR.**

Guía en inglés: [`README.md`](README.md)

## Qué incluye

- Skill: `skills/global-privacy-compliance-auditor/`
- Catálogo: jurisdicciones, frameworks (base ISO 27701/27001, NIST Privacy Framework, OWASP ASVS + opcionales), plataformas
- Escáner de señales read-only + servidor MCP (stdio)
- Collectors (prioridad alta + media) que usan **tu** sesión CLI; nunca capturan secretos
- Artefactos en `audit-runs/` y **Informe de cumplimiento** al cerrar
- Adapters: Copilot, Windsurf, Cursor, Codex, Claude Code

## Orden de autoridad

1. Ley / módulo jurisdiccional (vinculante)  
2. Estándares de guidance (baseline)  
3. Checks de plataforma (plus técnico)

## Requisitos

| Runtime | Versión | Notas |
|---|---|---|
| **Python** | **≥ 3.10** | Scripts, collectors, tests. **Solo stdlib** — no hace falta `pip install` para el engine. |
| **Node.js** | **≥ 20** | Solo si compilas/ejecutas el MCP (`mcp-server/`). Ver `mcp-server/package.json`. |

CLIs opcionales (aws, gcloud, doctl, etc.) las usan los collectors si declaras esas plataformas; no son dependencias pip.

Declarado en [`pyproject.toml`](pyproject.toml) (`requires-python`).

## Arranque rápido

```bash
python3 scripts/validate_normative_catalog.py
python3 scripts/fetch_normative_sources.py
python3 scripts/check_normative_versions.py --update
python3 scripts/write_audit_artifact.py demo

# Instala el skill una vez a nivel usuario (NO dentro del repo auditado)
python3 scripts/install_skill.py --agent cursor          # o: vscode-copilot | claude-code | codex | windsurf
# Luego abre cualquier repo objetivo y pide la auditoría; deja audit-runs/ en este clone del engine

cd mcp-server && npm install && npm run build
python3 scripts/package_release.py
```

## Modos de evaluación (primera pregunta)

El skill **no** empieza a escanear hasta que elijas:

1. **Por país (ley local)**  
2. **Solo estándares internacionales** (siempre los cuatro de base)  
3. **Combinado** (recomendado): país + estándares

Si tu país no está: te pasa el enlace de GitHub para proponerlo y puedes usar la opción 2 mientras tanto.

### Estándares de base (siempre en modos 2 y 3)

- **ISO/IEC 27701** — sistema de gestión de información de privacidad  
- **ISO/IEC 27001** — sistema de gestión de seguridad de la información  
- **NIST Privacy Framework** — gestión de riesgos de privacidad  
- **OWASP ASVS** — verificación de seguridad de aplicaciones  

Después puedes sumar opcionales (CSA CCM, NIST CSF, ISO 29134/42001, CIS, OECD, SOC 2 TSC, CSA CAIQ) con **Todos** / **Ninguno**.

## Cómo refrescar el corpus

```bash
python3 scripts/check_normative_versions.py --update
python3 scripts/validate_normative_catalog.py
```

“Última versión” del corpus **no** significa que estés certificado.

## Accesos a plataformas

Tú configuras CLI/login en tu máquina. El skill solo comprueba si hay sesión usable y, con tu permiso de alcance, corre checks read-only. Sin acceso → `not_collected` y sigue el resto del análisis. En producción, cada cambio se confirma uno a uno.

## Dónde vive el skill vs el target

| Pieza | Dónde |
|---|---|
| Install del skill | **Nivel usuario (default)** — rutas que documenta cada vendor (tabla abajo). Nunca dentro de la app auditada. |
| Registry / collectors / MCP / `audit-runs/` | Este clone del engine |
| App bajo revisión | Target solo lectura; cero writes de skill/install |

`python3 scripts/install_skill.py --agent <nombre>` escribe en **todas** las carpetas documentadas de ese agente:

| `--agent` | User (default) | Project (avanzado) |
|---|---|---|
| `cursor` | `~/.agents/skills`, `~/.cursor/skills` | `.agents/skills`, `.cursor/skills` |
| `vscode-copilot` | `~/.copilot/skills`, `~/.agents/skills` | `.github/skills` |
| `claude-code` | `~/.claude/skills` | `.claude/skills` |
| `codex` | `~/.agents/skills`, `~/.codex/skills` | `.agents/skills`, `.codex/skills` |
| `windsurf` | `~/.config/devin/skills`, `~/.agents/skills` | `.devin/skills`, `.agents/skills`, `.windsurf/skills` |

Detalle + MCP: `adapters/<agent>/`. `--scope project` solo para este monorepo o un checkout local explícito del skill.

### Flags de `install_skill.py`

| Flag | Default | Notas |
|---|---|---|
| `--agent` | *(obligatorio)* | `cursor`, `vscode-copilot`, `claude-code`, `codex`, `windsurf` |
| `--scope` | `user` | `user` o `project` |
| `--project-root` | `.` | Solo con `--scope project` |
| `--force` | off | Sobrescribe si la carpeta del skill ya existe |
| `--ensure-gitignore` / `--no-ensure-gitignore` | on | Solo con `--scope project` |

```bash
python3 scripts/install_skill.py --help
```

## Límites

- Read-only por defecto  
- Nunca pegues secretos en el chat  
- Señales de código ≠ prueba de tratamiento  
- El runtime autónomo del orquestador queda como especificación en este starter  

Más detalle: `docs/normative-corpus.md`, `docs/architecture-patterns.md`, y los README de `adapters/`.
