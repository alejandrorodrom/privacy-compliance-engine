#!/usr/bin/env python3
"""Tests for install paths, packaging, manifests, and audit artifact locations."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ManifestTests(unittest.TestCase):
    def test_plugin_json_agent_plugins_schema(self) -> None:
        payload = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(
            payload.get("$schema"),
            "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
        )
        self.assertEqual(payload.get("name"), "global-privacy-compliance-auditor")
        self.assertEqual(payload.get("license"), "MIT")

    def test_client_marketplaces_exist(self) -> None:
        paths = [
            ROOT / ".github" / "plugin" / "marketplace.json",
            ROOT / ".claude-plugin" / "marketplace.json",
            ROOT / ".claude-plugin" / "plugin.json",
            ROOT / ".codex-plugin" / "plugin.json",
            ROOT / ".cursor-plugin" / "marketplace.json",
            ROOT / ".cursor-plugin" / "plugin.json",
            ROOT / ".antigravity-plugin" / "plugin.json",
            ROOT / ".devin-plugin" / "plugin.json",
            ROOT / ".agents" / "plugins" / "marketplace.json",
            ROOT / "gemini-extension.json",
        ]
        for path in paths:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertTrue(path.is_file(), f"missing {path}")
                payload = json.loads(path.read_text(encoding="utf-8"))
                self.assertTrue(payload.get("name") or payload.get("plugins") is not None)

    def test_spdx_license_mit_on_plugin_manifests(self) -> None:
        paths = [
            ROOT / "plugin.json",
            ROOT / ".cursor-plugin" / "plugin.json",
            ROOT / ".claude-plugin" / "plugin.json",
            ROOT / ".codex-plugin" / "plugin.json",
            ROOT / ".antigravity-plugin" / "plugin.json",
            ROOT / ".devin-plugin" / "plugin.json",
        ]
        for path in paths:
            with self.subTest(path=str(path.relative_to(ROOT))):
                payload = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(payload.get("license"), "MIT")

    def test_codex_listing_limits_and_screenshots(self) -> None:
        codex = json.loads(
            (ROOT / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        iface = codex["interface"]
        self.assertLessEqual(len(iface["displayName"]), 30)
        self.assertLessEqual(len(iface["shortDescription"]), 30)
        shots = iface.get("screenshots") or []
        self.assertGreaterEqual(len(shots), 2)
        for rel in shots:
            path = ROOT / rel.lstrip("./")
            self.assertTrue(path.is_file(), f"missing screenshot {rel}")
        agents = json.loads(
            (ROOT / ".agents" / "plugins" / "marketplace.json").read_text(
                encoding="utf-8"
            )
        )
        entry_iface = agents["plugins"][0]["interface"]
        self.assertLessEqual(len(entry_iface["displayName"]), 30)
        self.assertLessEqual(len(entry_iface["shortDescription"]), 30)

    def test_antigravity_and_gemini_manifests(self) -> None:
        anti = json.loads(
            (ROOT / ".antigravity-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            anti.get("$schema"),
            "https://antigravity.google/schemas/v1/plugin.json",
        )
        gemini = json.loads((ROOT / "gemini-extension.json").read_text(encoding="utf-8"))
        server = gemini["mcpServers"]["privacy-compliance"]
        self.assertIn("${extensionPath}", server["args"][0])
        self.assertEqual(
            server["env"]["PRIVACY_ENGINE_ROOT"], "${extensionPath}"
        )

    def test_mcp_plugin_manifests(self) -> None:
        mcp = json.loads((ROOT / "mcp.json").read_text(encoding="utf-8"))
        self.assertIn("privacy-compliance", mcp["mcpServers"])
        self.assertIn("CURSOR_PLUGIN_ROOT", mcp["mcpServers"]["privacy-compliance"]["args"][0])
        claude = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
        self.assertIn("privacy-compliance", claude["mcpServers"])
        self.assertIn(
            "CLAUDE_PLUGIN_ROOT",
            claude["mcpServers"]["privacy-compliance"]["args"][0],
        )
        cursor_plugin = json.loads(
            (ROOT / ".cursor-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cursor_plugin.get("mcpServers"), "./mcp.json")
        claude_plugin = json.loads(
            (ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(claude_plugin.get("mcpServers"), "./.mcp.json")
        self.assertTrue((ROOT / "mcp-server" / "run.mjs").is_file())


class InstallAndPackageTests(unittest.TestCase):
    def test_default_scope_is_user(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "install_skill.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("user (default)", help_proc.stdout)
        self.assertIn("--update", help_proc.stdout)
        self.assertIn("all", help_proc.stdout)

    def test_install_vscode_copilot_and_windsurf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            for agent, rel, ignore_needle in [
                (
                    "vscode-copilot",
                    ".github/skills/global-privacy-compliance-auditor",
                    ".github/skills/",
                ),
                (
                    "windsurf",
                    ".devin/skills/global-privacy-compliance-auditor",
                    ".devin/",
                ),
                (
                    "cursor",
                    ".agents/skills/global-privacy-compliance-auditor",
                    ".agents/",
                ),
                (
                    "gemini",
                    ".gemini/skills/global-privacy-compliance-auditor",
                    ".gemini/skills/",
                ),
                (
                    "opencode",
                    ".opencode/skills/global-privacy-compliance-auditor",
                    ".opencode/",
                ),
                (
                    "antigravity",
                    ".agents/skills/global-privacy-compliance-auditor",
                    ".agents/",
                ),
            ]:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "install_skill.py"),
                        "--agent",
                        agent,
                        "--scope",
                        "project",
                        "--project-root",
                        str(project),
                        "--force",
                        "--skip-mcp-build",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                self.assertIn("WARNING", proc.stdout)
                skill_md = project / rel / "SKILL.md"
                self.assertTrue(skill_md.is_file(), f"missing {skill_md}")
                engine_catalog = (
                    project / rel / "engine" / "registry" / "catalog.json"
                )
                self.assertTrue(engine_catalog.is_file(), f"missing {engine_catalog}")
                scripts_dir = project / rel / "engine" / "scripts"
                for name in (
                    "write_audit_artifact.py",
                    "engine_paths.py",
                    "evaluate_obligations.py",
                    "inspection_runtime.py",
                    "co_inspection_fixture_lib.py",
                    "suggest_platforms.py",
                ):
                    self.assertTrue(
                        (scripts_dir / name).is_file(),
                        f"missing essential script {name} under {scripts_dir}",
                    )
                mcp_run = project / rel / "engine" / "mcp-server" / "run.mjs"
                self.assertTrue(mcp_run.is_file(), f"missing {mcp_run}")
                mcp_reg = project / rel / "engine" / "mcp.registration.json"
                self.assertTrue(mcp_reg.is_file(), f"missing {mcp_reg}")
                reg = json.loads(mcp_reg.read_text(encoding="utf-8"))
                self.assertIn("privacy-compliance", reg.get("mcpServers", {}))
                gitignore = (project / ".gitignore").read_text(encoding="utf-8")
                self.assertIn(ignore_needle, gitignore)
            self.assertTrue(
                (project / ".cursor/skills/global-privacy-compliance-auditor/SKILL.md").is_file()
            )
            self.assertTrue(
                (project / ".agents/skills/global-privacy-compliance-auditor/SKILL.md").is_file()
            )
            self.assertTrue(
                (project / ".windsurf/skills/global-privacy-compliance-auditor/SKILL.md").is_file()
            )

    def test_user_scope_does_not_touch_project_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            fake_home = project / "fake-home"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            cases = [
                ("cursor", fake_home / ".agents" / "skills"),
                ("vscode-copilot", fake_home / ".copilot" / "skills"),
                ("claude-code", fake_home / ".claude" / "skills"),
                ("codex", fake_home / ".agents" / "skills"),
                ("windsurf", fake_home / ".config" / "devin" / "skills"),
                ("gemini", fake_home / ".gemini" / "skills"),
                ("opencode", fake_home / ".config" / "opencode" / "skills"),
                ("antigravity", fake_home / ".gemini" / "config" / "skills"),
            ]
            for agent, user_skills in cases:
                with self.subTest(agent=agent):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "install_skill.py"),
                            "--agent",
                            agent,
                            "--force",
                            "--skip-mcp-build",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        cwd=str(project),
                        env=env,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                    skill_root = user_skills / "global-privacy-compliance-auditor"
                    self.assertTrue((skill_root / "SKILL.md").is_file())
                    self.assertTrue(
                        (skill_root / "engine" / "registry" / "catalog.json").is_file()
                    )
                    engine_scripts = skill_root / "engine" / "scripts"
                    for name in (
                        "write_audit_artifact.py",
                        "engine_paths.py",
                        "evaluate_obligations.py",
                        "inspection_runtime.py",
                        "co_inspection_fixture_lib.py",
                        "suggest_platforms.py",
                    ):
                        self.assertTrue(
                            (engine_scripts / name).is_file(),
                            f"missing essential script {name} for {agent} at {engine_scripts}",
                        )
                    self.assertTrue(
                        (skill_root / "engine" / "mcp-server" / "run.mjs").is_file(),
                        f"missing mcp-server for {agent}",
                    )
                    self.assertTrue(
                        (skill_root / "engine" / "mcp.registration.json").is_file(),
                        f"missing mcp.registration.json for {agent}",
                    )
                    self.assertFalse((project / ".agents").exists())
                    self.assertFalse((project / ".github" / "skills").exists())
                    self.assertFalse((project / ".devin").exists())
                    self.assertIn("Do not re-run install against the audit target", proc.stdout)
                    also_documented = {
                        "cursor": fake_home / ".cursor" / "skills",
                        "codex": fake_home / ".codex" / "skills",
                        "vscode-copilot": fake_home / ".agents" / "skills",
                        "windsurf": fake_home / ".agents" / "skills",
                        "gemini": fake_home / ".agents" / "skills",
                        "opencode": fake_home / ".agents" / "skills",
                        "antigravity": fake_home / ".gemini" / "skills",
                    }
                    if agent in also_documented:
                        self.assertTrue(
                            (
                                also_documented[agent]
                                / "global-privacy-compliance-auditor"
                                / "SKILL.md"
                            ).is_file(),
                            f"missing documented user path for {agent}",
                        )
                    if agent == "cursor":
                        plugin = (
                            fake_home
                            / ".cursor"
                            / "plugins"
                            / "local"
                            / "global-privacy-compliance-auditor"
                        )
                        self.assertTrue((plugin / "plugin.json").is_file())
                        self.assertTrue(
                            (plugin / ".cursor-plugin" / "plugin.json").is_file()
                        )
                        cursor_pin = json.loads(
                            (plugin / ".cursor-plugin" / "plugin.json").read_text(
                                encoding="utf-8"
                            )
                        )
                        self.assertEqual(cursor_pin.get("mcpServers"), "./mcp.json")
                        self.assertTrue(
                            (
                                plugin
                                / "skills"
                                / "global-privacy-compliance-auditor"
                                / "SKILL.md"
                            ).is_file()
                        )
                        self.assertTrue(
                            (plugin / "registry" / "catalog.json").is_file()
                        )
                        self.assertTrue((plugin / "mcp.json").is_file())
                        # Cursor must not ship Claude's .mcp.json / meta (wrong env var).
                        self.assertFalse((plugin / ".mcp.json").is_file())
                        self.assertFalse((plugin / ".claude-plugin").exists())
                        self.assertTrue(
                            (plugin / "mcp-server" / "run.mjs").is_file()
                        )
                        # Plugin-embedded MCP only — no dual merge into user mcp.json.
                        cursor_mcp = fake_home / ".cursor" / "mcp.json"
                        if cursor_mcp.is_file():
                            merged = json.loads(
                                cursor_mcp.read_text(encoding="utf-8")
                            )
                            self.assertNotIn(
                                "privacy-compliance",
                                merged.get("mcpServers", {}),
                            )
                        self.assertIn("plugin-embedded only", proc.stdout)
                        self.assertIn("installed plugin", proc.stdout)
                    if agent == "antigravity":
                        plugin = (
                            fake_home
                            / ".gemini"
                            / "config"
                            / "plugins"
                            / "global-privacy-compliance-auditor"
                        )
                        self.assertTrue((plugin / "plugin.json").is_file())
                        self.assertTrue(
                            (plugin / ".antigravity-plugin" / "plugin.json").is_file()
                        )
                        self.assertTrue(
                            (
                                plugin
                                / "skills"
                                / "global-privacy-compliance-auditor"
                                / "SKILL.md"
                            ).is_file()
                        )
                        self.assertTrue(
                            (plugin / "registry" / "catalog.json").is_file()
                        )
                        plugin_scripts = plugin / "scripts"
                        for name in (
                            "write_audit_artifact.py",
                            "engine_paths.py",
                            "evaluate_obligations.py",
                            "inspection_runtime.py",
                            "co_inspection_fixture_lib.py",
                            "suggest_platforms.py",
                        ):
                            self.assertTrue(
                                (plugin_scripts / name).is_file(),
                                f"missing plugin script {name}",
                            )
                        self.assertTrue((plugin / "mcp.json").is_file())
                        self.assertFalse((plugin / ".mcp.json").is_file())
                        self.assertFalse((plugin / ".claude-plugin").exists())
                        self.assertTrue(
                            (plugin / "mcp-server" / "run.mjs").is_file()
                        )
                        # Plugin-embedded MCP — do not also merge user config.
                        ag_mcp = (
                            fake_home
                            / ".gemini"
                            / "config"
                            / "mcp_config.json"
                        )
                        if ag_mcp.is_file():
                            merged = json.loads(ag_mcp.read_text(encoding="utf-8"))
                            self.assertNotIn(
                                "privacy-compliance",
                                merged.get("mcpServers", {}),
                            )
                        gemini_cli_mcp = fake_home / ".gemini" / "mcp.json"
                        if gemini_cli_mcp.is_file():
                            merged = json.loads(
                                gemini_cli_mcp.read_text(encoding="utf-8")
                            )
                            self.assertNotIn(
                                "privacy-compliance",
                                merged.get("mcpServers", {}),
                            )
                        self.assertIn("plugin-embedded only", proc.stdout)
                        self.assertIn("installed plugin", proc.stdout)

    def test_update_refreshes_existing_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            fake_home = project / "fake-home"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            cmd_base = [
                sys.executable,
                str(ROOT / "scripts" / "install_skill.py"),
                "--agent",
                "cursor",
                "--skip-mcp-build",
            ]
            first = subprocess.run(
                [*cmd_base, "--force"],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
            skill = (
                fake_home
                / ".agents"
                / "skills"
                / "global-privacy-compliance-auditor"
            )
            marker = skill / "CUSTOM_MARKER.txt"
            marker.write_text("stale", encoding="utf-8")
            second = subprocess.run(
                [*cmd_base, "--update"],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
            self.assertIn("updating existing install", second.stdout)
            self.assertFalse(marker.exists())
            self.assertTrue((skill / "engine" / "ENGINE_ROOT.json").is_file())
            plugin = (
                fake_home
                / ".cursor"
                / "plugins"
                / "local"
                / "global-privacy-compliance-auditor"
            )
            self.assertTrue((plugin / "ENGINE_ROOT.json").is_file())
            self.assertTrue((plugin / "plugin.json").is_file())

    def test_cursor_update_heals_dual_mcp_registration(self) -> None:
        """Older installers merged ~/.cursor/mcp.json + plugin MCP; update heals."""
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake-home"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            plugin = (
                fake_home
                / ".cursor"
                / "plugins"
                / "local"
                / "global-privacy-compliance-auditor"
            )
            plugin.mkdir(parents=True)
            (plugin / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "privacy-compliance": {
                                "command": "node",
                                "args": [
                                    "${CLAUDE_PLUGIN_ROOT}/mcp-server/run.mjs"
                                ],
                            }
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            cursor_mcp = fake_home / ".cursor" / "mcp.json"
            cursor_mcp.parent.mkdir(parents=True, exist_ok=True)
            cursor_mcp.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "privacy-compliance": {
                                "command": "node",
                                "args": ["/tmp/fake/run.mjs"],
                            },
                            "other-server": {"command": "echo"},
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "install_skill.py"),
                    "--agent",
                    "cursor",
                    "--update",
                    "--skip-mcp-build",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertTrue((plugin / "mcp.json").is_file())
            self.assertFalse((plugin / ".mcp.json").is_file())
            self.assertIn("mcp heal", proc.stdout)
            merged = json.loads(cursor_mcp.read_text(encoding="utf-8"))
            self.assertNotIn("privacy-compliance", merged.get("mcpServers", {}))
            self.assertIn("other-server", merged.get("mcpServers", {}))

    def test_mcp_layout_invariants(self) -> None:
        """Layouts must not reintroduce dual plugin + .mcp.json registration."""
        import importlib.util

        path = ROOT / "scripts" / "install_skill.py"
        spec = importlib.util.spec_from_file_location("install_skill_under_test", path)
        assert spec and spec.loader
        inst = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = inst
        spec.loader.exec_module(inst)
        inst._assert_mcp_layout_invariants()
        for agent, layout in inst.AGENT_LAYOUTS.items():
            with self.subTest(agent=agent):
                if layout.plugin_user_paths:
                    self.assertTrue(
                        layout.plugin_mcp_manifests,
                        f"{agent} plugin MCP manifests empty",
                    )
                    self.assertNotIn(
                        ".mcp.json",
                        layout.plugin_mcp_manifests,
                        f"{agent} must not ship Claude .mcp.json into local plugin",
                    )

    def test_every_agent_single_mcp_registration_path(self) -> None:
        """User-scope: plugin agents never merge; skill agents merge once."""
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake-home"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            agents = [
                "cursor",
                "vscode-copilot",
                "claude-code",
                "codex",
                "windsurf",
                "gemini",
                "opencode",
                "antigravity",
            ]
            plugin_agents = {"cursor", "antigravity"}
            user_mcp_rel = {
                "cursor": [".cursor/mcp.json"],
                "claude-code": [".claude/mcp.json", ".mcp.json"],
                "vscode-copilot": [".copilot/mcp.json", ".vscode/mcp.json"],
                "codex": [".codex/mcp.json"],
                "windsurf": [
                    ".config/devin/mcp_config.json",
                    ".codeium/windsurf/mcp_config.json",
                ],
                "gemini": [".gemini/mcp.json"],
                "opencode": [".config/opencode/mcp.json"],
                "antigravity": [
                    ".gemini/config/mcp_config.json",
                    ".gemini/mcp.json",
                ],
            }
            for agent in agents:
                with self.subTest(agent=agent):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "install_skill.py"),
                            "--agent",
                            agent,
                            "--force",
                            "--skip-mcp-build",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        env=env,
                    )
                    self.assertEqual(
                        proc.returncode, 0, proc.stderr + proc.stdout
                    )
                    for rel in user_mcp_rel[agent]:
                        path = fake_home / rel
                        if agent in plugin_agents:
                            if path.is_file():
                                data = json.loads(
                                    path.read_text(encoding="utf-8")
                                )
                                self.assertNotIn(
                                    "privacy-compliance",
                                    data.get("mcpServers", {}),
                                    f"{agent} must not merge into {rel}",
                                )
                        else:
                            self.assertTrue(
                                path.is_file(),
                                f"{agent} should write {rel}",
                            )
                            data = json.loads(path.read_text(encoding="utf-8"))
                            self.assertIn(
                                "privacy-compliance",
                                data.get("mcpServers", {}),
                            )

    def test_agent_all_does_not_dual_register_gemini_family(self) -> None:
        """--agent all: Antigravity plugin MCP wins; Gemini CLI file stays clean."""
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake-home"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            gemini_mcp = fake_home / ".gemini" / "mcp.json"
            gemini_mcp.parent.mkdir(parents=True)
            gemini_mcp.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "privacy-compliance": {
                                "command": "node",
                                "args": ["/tmp/stale/run.mjs"],
                            }
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "install_skill.py"),
                    "--agent",
                    "all",
                    "--force",
                    "--skip-mcp-build",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            plugin = (
                fake_home
                / ".gemini"
                / "config"
                / "plugins"
                / "global-privacy-compliance-auditor"
            )
            self.assertTrue((plugin / "mcp.json").is_file())
            self.assertFalse((plugin / ".mcp.json").is_file())
            if gemini_mcp.is_file():
                data = json.loads(gemini_mcp.read_text(encoding="utf-8"))
                self.assertNotIn(
                    "privacy-compliance", data.get("mcpServers", {})
                )
            cursor_plugin = (
                fake_home
                / ".cursor"
                / "plugins"
                / "local"
                / "global-privacy-compliance-auditor"
            )
            self.assertTrue((cursor_plugin / "mcp.json").is_file())
            self.assertFalse((cursor_plugin / ".mcp.json").is_file())
            self.assertFalse((cursor_plugin / ".claude-plugin").exists())
            cursor_mcp = fake_home / ".cursor" / "mcp.json"
            if cursor_mcp.is_file():
                data = json.loads(cursor_mcp.read_text(encoding="utf-8"))
                self.assertNotIn(
                    "privacy-compliance", data.get("mcpServers", {})
                )

    def test_package_release_creates_three_zips_with_engine(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "package_release.py")],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dist = ROOT / "dist"
        zips = list(dist.glob("*.zip"))
        self.assertGreaterEqual(len(zips), 3)
        skill_zip = max(
            (p for p in zips if "skill-" in p.name), key=lambda p: p.stat().st_mtime
        )
        plugin_zip = max(
            (p for p in zips if "plugin-" in p.name), key=lambda p: p.stat().st_mtime
        )
        with zipfile.ZipFile(skill_zip) as zf:
            names = zf.namelist()
            self.assertTrue(any(n.endswith("SKILL.md") for n in names))
            self.assertTrue(
                any(n.endswith("engine/registry/catalog.json") for n in names),
                names[:20],
            )
            for script in ("inspection_runtime.py", "co_inspection_fixture_lib.py"):
                self.assertTrue(
                    any(n.endswith(f"engine/scripts/{script}") for n in names),
                    f"skill zip missing engine/scripts/{script}",
                )
        with zipfile.ZipFile(plugin_zip) as zf:
            names = zf.namelist()
            self.assertIn("scripts/inspection_runtime.py", names)
            self.assertIn("scripts/co_inspection_fixture_lib.py", names)
            self.assertIn("plugin.json", names)
            self.assertIn("gemini-extension.json", names)
            self.assertIn("mcp.json", names)
            self.assertIn(".mcp.json", names)
            self.assertIn(".devin-plugin/plugin.json", names)
            self.assertIn(".antigravity-plugin/plugin.json", names)
            self.assertIn("assets/screenshots/questionnaire.png", names)
            self.assertTrue(any(n.endswith("marketplace.json") for n in names))
            self.assertTrue(any("registry/catalog.json" in n for n in names))


class AuditArtifactTests(unittest.TestCase):
    def test_demo_closes_with_report_and_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "write_audit_artifact.py"),
                    "demo",
                    "--target",
                    str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            run_dir = Path(proc.stdout.strip()).resolve()
            self.assertEqual(run_dir.parent, (target / "privacy-audit").resolve())
            self.assertTrue((run_dir / "compliance-report.md").is_file())
            self.assertTrue((run_dir / "compliance-report.json").is_file())
            self.assertTrue((run_dir / "compliance-report.es.md").is_file())
            self.assertTrue((run_dir / "frameworks").is_dir())
            self.assertTrue((run_dir / "integrity" / "checksums.sha256").is_file())
            self.assertTrue((run_dir / "code" / "privacy_inventory.json").is_file())
            self.assertTrue((run_dir / "platforms" / "cloudflare" / "summary.json").is_file())
            plat = json.loads(
                (run_dir / "platforms" / "cloudflare" / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(plat.get("collector_status"), "not_collected")
            findings = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8")).get(
                "items"
            ) or []
            self.assertGreater(len(findings), 0)
            for finding in findings:
                blob = " ".join(
                    [
                        str(finding.get("status") or ""),
                        str(finding.get("title") or ""),
                        str(finding.get("summary") or ""),
                        " ".join(str(x) for x in (finding.get("evidence_refs") or [])),
                    ]
                ).lower()
                if "not_collected" in blob or "not collected" in blob:
                    self.assertNotIn(
                        finding.get("status"),
                        {"gap", "fail"},
                        msg=f"not_collected must not be a product gap: {finding.get('id')}",
                    )
            md = (run_dir / "compliance-report.md").read_text(encoding="utf-8")
            self.assertIn("Executive summary", md)
            self.assertIn("Priority findings (P0/P1)", md)
            self.assertIn("findings/", md)
            self.assertIn("compliance-report.json", md)
            self.assertNotIn("**Functional:**", md)
            self.assertNotIn("**Technical:**", md)
            # Old didactic anti-pattern: sole finding was P1 [gap] for not_collected.
            self.assertNotIn("Platform evidence not collected", md)
            self.assertNotRegex(md, r"\[gap\].*not_collected")

    def test_init_target_and_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = (Path(tmp) / "app").resolve()
            target.mkdir()
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "write_audit_artifact.py"),
                    "init",
                    "--mode",
                    "jurisdiction",
                    "--modules",
                    "eu-gdpr",
                    "--target",
                    str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            run_dir = Path(proc.stdout.strip()).resolve()
            self.assertTrue((run_dir / "manifest.json").is_file())
            self.assertEqual(run_dir.parent.name, "privacy-audit")
            self.assertEqual(run_dir.parent.parent, target)

            custom = (Path(tmp) / "custom-run").resolve()
            proc2 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "write_audit_artifact.py"),
                    "init",
                    "--mode",
                    "global_standards",
                    "--frameworks",
                    "iso27701",
                    "--out",
                    str(custom),
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertEqual(Path(proc2.stdout.strip()).resolve(), custom)
            self.assertTrue((custom / "manifest.json").is_file())

    def test_tech_scope_modules_finalize_includes_out_of_scope_reminders(self) -> None:
        for module_id, needle in (
            ("pe-lpdp", "RNPDP"),
            ("ar-pdpa", "AAIP"),
            ("co-1581", "RNBD"),
            ("mx-lfpdppp", "ARCO"),
            ("ec-lopdp", "SPDP"),
            ("br-lgpd", "ANPD"),
            ("cl-privacy", "APDP"),
            ("eu-gdpr", "EDPB"),
            ("us-ccpa-cpra", "CPPA"),
            ("uk-gdpr", "ICO"),
            ("uy-privacy", "URCDP"),
            ("ca-pipeda", "OPC"),
        ):
            with self.subTest(module=module_id):
                with tempfile.TemporaryDirectory() as tmp:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "write_audit_artifact.py"),
                            "init",
                            "--mode",
                            "jurisdiction",
                            "--modules",
                            module_id,
                            "--target",
                            tmp,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        cwd=str(ROOT),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    run_dir = Path(proc.stdout.strip())
                    write_json = __import__("json").dumps
                    (run_dir / "findings" / "index.json").write_text(
                        write_json({"items": []}) + "\n", encoding="utf-8"
                    )
                    fin = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "write_audit_artifact.py"),
                            "finalize",
                            "--run-dir",
                            str(run_dir),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        cwd=str(ROOT),
                    )
                    self.assertEqual(fin.returncode, 0, fin.stderr)
                    report = __import__("json").loads(
                        (run_dir / "compliance-report.json").read_text(encoding="utf-8")
                    )
                    self.assertGreaterEqual(len(report.get("out_of_scope_reminders") or []), 5)
                    md_en = (run_dir / "compliance-report.md").read_text(encoding="utf-8")
                    md_es = (run_dir / "compliance-report.es.md").read_text(encoding="utf-8")
                    self.assertIn("artefacto de investigación", md_es.lower())
                    self.assertIn("Out-of-scope reminders (jurisdiction)", md_en)
                    self.assertIn("Recordatorios fuera de alcance (jurisdicción)", md_es)
                    self.assertIn(needle, md_en)
                    self.assertIn(needle, md_es)
                    for rem in report.get("out_of_scope_reminders") or []:
                        self.assertEqual(rem.get("module_id"), module_id)

    def test_framework_point_by_point_report_touched_default(self) -> None:
        for framework_id, check_id, min_module_checks in (
            ("iso27701", "iso27701-tc-a-7-2-1", 45),
            ("iso27001", "iso27001-tc-a-5-1", 90),
            ("asvs", "asvs-tc-v1-1-1", 300),
            ("nist-pf", "nist-pf-tc-cm-aw-p1", 90),
            ("soc2-tsc", "soc2-tc-a1-1", 55),
            ("nist-csf", "nist-csf-tc-de-ae-02", 100),
            ("cis-controls", "cis-tc-1-1", 140),
            ("csa-ccm", "csa-ccm-tc-ana-01", 200),
            ("csa-caiq", "csa-caiq-tc-ana-01-1", 280),
            ("iso42001", "iso42001-tc-a-2-2", 35),
            ("iso29134", "iso29134-tc-5-1", 30),
            ("oecd-privacy", "oecd-tc-01-collection-limitation", 10),
            ("iapp-info", "iapp-tc-i-a-1", 45),
        ):
            with self.subTest(framework=framework_id):
                with tempfile.TemporaryDirectory() as tmp:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "write_audit_artifact.py"),
                            "init",
                            "--mode",
                            "global_standards",
                            "--frameworks",
                            framework_id,
                            "--target",
                            tmp,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        cwd=str(ROOT),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    run_dir = Path(proc.stdout.strip())
                    manifest = __import__("json").loads(
                        (run_dir / "manifest.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(manifest.get("framework_report_mode"), "touched")
                    finding = {
                        "id": f"finding-{framework_id}-demo",
                        "status": "pass",
                        "priority": "P2",
                        "title": f"{framework_id} demo signal",
                        "summary": "demo",
                        "tech_check_ids": [check_id],
                        "control_ids": [],
                        "obligation_ids": [],
                        "jurisdiction_ids": [],
                    }
                    (run_dir / "findings" / "index.json").write_text(
                        __import__("json").dumps({"items": [finding]}) + "\n",
                        encoding="utf-8",
                    )
                    fin = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "write_audit_artifact.py"),
                            "finalize",
                            "--run-dir",
                            str(run_dir),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        cwd=str(ROOT),
                    )
                    self.assertEqual(fin.returncode, 0, fin.stderr)
                    fw_json = run_dir / "frameworks" / f"framework-{framework_id}.json"
                    fw_md = run_dir / "frameworks" / f"framework-{framework_id}.md"
                    self.assertTrue(fw_json.is_file())
                    self.assertTrue(fw_md.is_file())
                    payload = __import__("json").loads(fw_json.read_text(encoding="utf-8"))
                    self.assertEqual(payload.get("framework_report_mode"), "touched")
                    self.assertGreaterEqual(
                        payload.get("total_checks_in_module", 0), min_module_checks
                    )
                    self.assertEqual(payload.get("total_checks"), 1)
                    self.assertEqual(payload["counts"].get("pass"), 1)
                    self.assertGreaterEqual(
                        payload["counts"].get("omitted_untouched", 0), min_module_checks - 1
                    )
                    main = __import__("json").loads(
                        (run_dir / "compliance-report.json").read_text(encoding="utf-8")
                    )
                    self.assertTrue(main.get("framework_point_by_point"))
                    md_en = (run_dir / "compliance-report.md").read_text(encoding="utf-8")
                    md_es = (run_dir / "compliance-report.es.md").read_text(encoding="utf-8")
                    self.assertIn("Point-by-point framework reports", md_en)
                    self.assertIn("Informes punto a punto", md_es)
                    fw_md_text = fw_md.read_text(encoding="utf-8")
                    self.assertIn("Point-by-point report", fw_md_text)
                    self.assertNotIn("Informe punto a punto", fw_md_text)
                    # Framework certification reminders stay under frameworks/, not root landing.
                    self.assertEqual(main.get("out_of_scope_reminders") or [], [])
                    self.assertTrue(
                        any(
                            "certific"
                            in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower()
                            for r in payload.get("out_of_scope_reminders") or []
                        )
                    )

    def test_framework_report_mode_full(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "write_audit_artifact.py"),
                    "init",
                    "--mode",
                    "global_standards",
                    "--frameworks",
                    "oecd-privacy",
                    "--framework-report-mode",
                    "full",
                    "--target",
                    tmp,
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            run_dir = Path(proc.stdout.strip())
            fin = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "write_audit_artifact.py"),
                    "finalize",
                    "--run-dir",
                    str(run_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(fin.returncode, 0, fin.stderr)
            payload = __import__("json").loads(
                (run_dir / "frameworks" / "framework-oecd-privacy.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(payload.get("framework_report_mode"), "full")
            self.assertGreaterEqual(payload.get("total_checks", 0), 10)
            self.assertEqual(payload["counts"].get("omitted_untouched", 0), 0)


class EnginePathsTests(unittest.TestCase):
    def test_resolve_monorepo_root(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "engine_paths.py")],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(Path(proc.stdout.strip()).resolve(), ROOT.resolve())


def _load_catalog_validator():
    import importlib.util

    path = ROOT / "scripts" / "validate_normative_catalog.py"
    spec = importlib.util.spec_from_file_location("validate_normative_catalog", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _conforming_jurisdiction() -> dict:
    core = [
        ("project_name", False),
        ("stack", True),
        ("infrastructure", True),
        ("data_stores", True),
        ("data_categories", True),
        ("data_subjects", True),
        ("integrations_egress", True),
        ("rights_tech_channel", True),
        ("retention_jobs", True),
        ("marketing_channels", True),
        ("security_observability", True),
    ]
    prompts = [
        {
            "id": prompt_id,
            "question_en": "Question text for the structural fixture.",
            "question_es": "Pregunta de la prueba estructural del módulo.",
            "why_en": "Why this structural question exists.",
            "why_es": "Por qué existe esta pregunta estructural.",
            "allow_unknown": allow_unknown,
        }
        for prompt_id, allow_unknown in core
    ]
    return {
        "id": "co-1581",
        "display_name": "Colombia — Ley 1581",
        "jurisdiction": "CO",
        "type": "binding",
        "canonical_url": "https://example.com/law",
        "citation": "Ley 1581",
        "effective_dates": {"law_enacted": "2012-10-17"},
        "applicability": "Alcance técnico de prueba para el schema maestro de jurisdicción.",
        "review_status": "unverified",
        "redistribution": "link_only",
        "update_policy": "latest",
        "source_language": "es",
        "version": "research-structure",
        "version_check_url": "https://example.com/check",
        "requirements_status": "populated",
        "requirements_status_note": "Inventario parcial de prueba estructural.",
        "normative_instruments": [
            {
                "id": "co-law-1581",
                "name": "Ley 1581 de 2012",
                "instrument_type": "law",
                "source_nature": "binding",
                "official_url": "https://example.com/law",
                "effective_status": "in_force",
                "verified_at": "2026-12-13",
                "notes": "Instrumento de prueba.",
            }
        ],
        "source_nature_taxonomy": {
            "allowed": [
                "binding",
                "recommended",
                "guidance",
                "conditional",
                "contractual_framework",
                "not_in_force_internationally",
            ],
            "notes": "Taxonomía cerrada de naturaleza por instrumento.",
        },
        "obligations": [
            {
                "id": "tech_pii_inventory",
                "topic": "other",
                "summary": "Inventario técnico de prueba, sin afirmar cobertura.",
                "citation": "Ley 1581",
                "evidence_kinds": ["code"],
                "runtime_applicability": {
                    "classification": "baseline",
                    "condition": "Hay datos personales.",
                    "default_state": "applicable",
                    "unknown_resolution": "requires_review",
                    "not_applicable_justification": "Sin datos personales.",
                    "runtime_states": ["applicable", "not_applicable", "requires_review", "not_assessed"],
                },
                "normative_evidence": [
                    {
                        "reference_id": "co-law-1581-art4",
                        "instrument_id": "co-law-1581",
                        "instrument": "Ley 1581",
                        "article": "4",
                        "numeral": None,
                        "official_source_url": "https://example.com/law",
                        "official_page": None,
                        "official_excerpt": "Extracto de prueba ya presente.",
                        "normative_requirement": "Definición.",
                        "technical_mapping": "Qué mira el escáner.",
                        "requirement_nature": "definicion_normativa",
                        "applicability_conditions": "Siempre.",
                        "verification_status": "verified",
                        "evidence_role": "primary",
                    }
                ],
                "normative_validation": {
                    "reference_count": 1,
                    "primary_reference_count": 1,
                    "shared_reference_count": 0,
                    "context_only_reference_count": 0,
                },
                "technical_coverage_status": "pending",
            }
        ],
        "inspection_checks": [],
        "intake_prompts": prompts,
        "framework_mappings": [
            {"obligation_id": "tech_pii_inventory", "control_ids": ["iso27701:pii-inventory"]}
        ],
        "control_mappings": [
            {"obligation_id": "tech_pii_inventory", "control_ids": ["iso27701:pii-inventory"]}
        ],
        "mapping_policy": {
            "canonical_relation": "framework_mappings",
            "control_mappings": "generated_alias_of_framework_mappings — do not edit independently",
            "semantics": "Complementary frameworks only; never the local legal basis for Colombia.",
            "normative_basis": "obligations[].normative_evidence + normative_instruments",
            "inspection_checks": "not_specified",
            "module_type_field": "schema requires type=binding; per-instrument nature is source_nature_taxonomy",
        },
        "out_of_scope_reminders": [
            {
                "id": "remind_registration",
                "title_es": "Inscripción",
                "title_en": "Registration",
                "summary_es": "Fuera del motor técnico de esta pasada.",
                "summary_en": "Outside the technical engine for this pass.",
                "citation": "Ley 1581",
            }
        ],
        "coverage_model": {
            "scope": "tech_only",
            "covers": ["technical_controls_investigable_in_code_app_infra"],
            "does_not_cover": ["full_legal_obligation_universe"],
            "claim_forbidden": "No afirmar cobertura integral de la Ley 1581 ni certificación.",
            "modality_note": "Las obligaciones son pistas técnicas, no el régimen jurídico completo.",
            "semantic_dimensions": {
                "requirement_nature": "Clase de disposición normativa. No expresa cobertura del escáner.",
                "applicability_conditions": "Cuándo aplica la disposición.",
                "verification_status": "Correspondencia con el texto oficial, no cobertura del escáner.",
                "technical_coverage_status": "Cuánto puede ver el escáner. Separado de verification_status.",
                "technical_mapping": "Qué comprueba el escáner y qué queda fuera.",
                "evidence_role": "primary, shared o context_only.",
                "anti_pattern": "No usar verification_status para límites del motor.",
            },
            "gapfill_pass": "structure-test",
        },
        "catalogue_changelog": {
            "evaluated_at": "2026-12-13",
            "decision": "structure_aligned_review_status_unchanged",
            "removed_obligation_ids": [],
            "merged_into": {},
            "split_from": {},
            "added_obligation_ids": [],
            "obligation_actions": {"tech_pii_inventory": "CONSERVAR"},
            "priority_next": [],
        },
        "disclaimer": "Research scaffold. Unverified. Not legal advice.",
        "validation": {
            "checked_at": "2026-12-13",
            "dates_status": "unchecked",
            "citation_spot_check": "not_this_pass",
            "notes": "Fixture mínimo para probar el schema.",
            "stale_risk": "medium",
            "catalogue_maturity": "partial_under_review",
            "coverage_note": "Prueba.",
            "counts_from_technical_coverage_status": {"pending": 1},
            "obligation_ids": ["tech_pii_inventory"],
            "normative_evidence_nature_counts": {"definicion_normativa": 1},
            "normative_evidence_verification_counts": {"verified": 1},
            "runtime_applicability_defined_count": 1,
            "runtime_applicability_total_obligations": 1,
            "inspection_checks_count": 0,
            "inspection_checks_status": "not_specified",
            "obligations_with_specified_checks": 0,
            "fixtures_status": "not_specified",
        },
    }


class ValidateCatalogTests(unittest.TestCase):
    def test_conforming_jurisdiction_passes_master_schema(self) -> None:
        module = _load_catalog_validator()
        validator = module.jurisdiction_validator()
        controls = module.load_framework_control_ids()
        errors = module.validate_jurisdiction(_conforming_jurisdiction(), validator, controls)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_loose_root_and_catalogue_action_fail(self) -> None:
        module = _load_catalog_validator()
        validator = module.jurisdiction_validator()
        controls = module.load_framework_control_ids()
        data = _conforming_jurisdiction()
        data["law_url"] = "https://example.com/loose"
        data["obligations"][0]["catalogue_action"] = "MODIFICAR"
        errors = module.validate_jurisdiction(data, validator, controls)
        self.assertTrue(any(item.startswith("schema:(root):") for item in errors), errors)
        self.assertTrue(any("catalogue_action" in item for item in errors), errors)


if __name__ == "__main__":
    unittest.main()
