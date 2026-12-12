# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] — 2026-12-12

### Added

- First public release of **Global Privacy Compliance Auditor** as a portable agent skill/plugin.
- Multi-agent packaging: Cursor / Grok Build, VS Code Copilot, Claude Code, Codex, Gemini CLI, Windsurf/Devin, OpenCode, Antigravity.
- Bundled local MCP (`privacy-compliance`) over the Python engine (stdio).
- Jurisdiction and framework registry modules with progressive disclosure.
- Platform collectors and mandatory MCP deepen gate after access.
- Installer (`scripts/install_skill.py`) and release packaging (`scripts/package_release.py`).
- Product pages for marketplace listings (homepage, privacy, terms, support).
- CONTRIBUTING (EN/ES) + PR template: how to open PRs, when to touch `CHANGELOG.md`, and how release version bumps auto-tag on `main`.

### Fixed

- Release tag workflow: set git identity before annotated `git tag -a` (exit 128), and allow `workflow_dispatch` recovery when a version tag was never created.

### Notes

- Not legal advice. Does not issue ISO, SOC, STAR, or similar certificates.
- Audit artifacts are written under `privacy-audit/` in the **audited** repository.

## [0.1.0] — 2026

### Added

- Initial scaffold: skill, registry, collectors, evaluation scripts, and adapter manifests.
