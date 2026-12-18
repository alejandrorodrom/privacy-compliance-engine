#!/usr/bin/env python3
"""Collector smoke tests (no live cloud required)."""

from __future__ import annotations

import importlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from collectors.base import evaluate_flags, redact  # noqa: E402
from collectors.env_usage import audit_env_usage_hygiene, scan_env_usage  # noqa: E402
from collectors.runner import _load_handlers, collect_platform  # noqa: E402


class CollectorTests(unittest.TestCase):
    def test_aws_writes_access_and_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "aws"
            summary = collect_platform("aws", out, offline=True, scan_root=ROOT)
            access = json.loads((out / "access.json").read_text(encoding="utf-8"))
            self.assertEqual(access["platform_id"], "aws")
            self.assertEqual(access["secret_material"], "never_captured")
            self.assertFalse(access["env_values_read"])
            self.assertTrue(access["env_usage_audited"])
            self.assertIn("checks", summary)
            check_files = list((out / "checks").glob("*.json"))
            self.assertGreaterEqual(len(check_files), 6)

    def test_all_platform_profiles_load(self) -> None:
        platforms = list((ROOT / "registry" / "platforms").glob("*.json"))
        self.assertGreaterEqual(len(platforms), 10)
        with tempfile.TemporaryDirectory() as tmp:
            for path in platforms:
                pid = path.stem
                summary = collect_platform(pid, Path(tmp) / pid, offline=True, scan_root=ROOT)
                self.assertGreaterEqual(len(summary["checks"]), 5)

    def test_deep_profiles_have_handlers_and_no_stubs(self) -> None:
        platforms = list((ROOT / "registry" / "platforms").glob("*.json"))
        for path in platforms:
            profile = json.loads(path.read_text(encoding="utf-8"))
            pid = profile["id"]
            self.assertGreaterEqual(len(profile["checks"]), 5, pid)
            for check in profile["checks"]:
                self.assertEqual(check["collector_status"], "implemented", check["id"])
                self.assertIn("description_en", check)
                self.assertIn("privacy_signals", check)
            mod = importlib.import_module(f"collectors.{pid}")
            handlers = getattr(mod, "HANDLERS", {})
            for check in profile["checks"]:
                self.assertIn(check["id"], handlers, f"missing handler {check['id']}")

    def test_vps_offline_without_inventory_is_not_product_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary = collect_platform("vps", Path(tmp) / "vps", offline=True, scan_root=ROOT)
            statuses = summary["statuses"]
            self.assertTrue(statuses)
            for cid, st in statuses.items():
                self.assertNotIn(
                    st,
                    {"gap", "fail"},
                    msg=f"{cid} should not be product gap without inventory (got {st})",
                )
                self.assertIn(st, {"not_collected", "tooling_incomplete", "skipped_by_user"})

    def test_vps_inventory_flag_not_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "inv.json"
            inv.write_text(
                json.dumps(
                    {
                        "ssh_keys_only": True,
                        "disk_encryption": True,
                        "firewall": "ufw",
                        "provider": "example-vps",
                        "region": "mad1",
                        "country": "ES",
                        "backups": True,
                        "offsite": True,
                        "retention_days": 14,
                        "unattended_upgrades": True,
                        "os_version": "Ubuntu 24.04",
                        "syslog": True,
                        "auditd": True,
                        "databases": ["postgres"],
                    }
                ),
                encoding="utf-8",
            )
            out = Path(tmp) / "vps"
            summary = collect_platform(
                "vps", out, offline=True, inventory_path=inv, scan_root=ROOT
            )
            statuses = summary["statuses"]
            self.assertNotEqual(statuses.get("vps-access-review"), "not_collected")
            access = json.loads((out / "checks" / "vps-access-review.json").read_text(encoding="utf-8"))
            self.assertIn(access["status"], {"pass", "gap", "fail"})

    def test_collectors_source_never_reads_process_environ(self) -> None:
        import ast

        for path in (ROOT / "collectors").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr == "environ":
                    # Allow Attribute(.environ) inside env_usage pattern source strings;
                    # ban only runtime ``os.environ`` loads.
                    if isinstance(node.value, ast.Name) and node.value.id == "os":
                        self.fail(f"{path.name} references os.environ")
                if isinstance(node, ast.Call):
                    func = node.func
                    if isinstance(func, ast.Name) and func.id == "getenv":
                        self.fail(f"{path.name} calls getenv")
                    if isinstance(func, ast.Attribute) and func.attr == "getenv":
                        if isinstance(func.value, ast.Name) and func.value.id == "os":
                            self.fail(f"{path.name} calls os.getenv")
            text = path.read_text(encoding="utf-8")
            for token in ("CLOUDFLARE_API_TOKEN", "VPS_INVENTORY_JSON", "PRIVACY_COLLECTOR_MODE"):
                self.assertNotIn(token, text, f"{path.name} contains {token}")

    def test_env_usage_scan_names_not_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".env.example").write_text("API_SECRET=\nPUBLIC_URL=\n", encoding="utf-8")
            (root / "app.js").write_text(
                "const x = process.env.API_SECRET;\nconst y = process.env.NEXT_PUBLIC_API_SECRET;\n",
                encoding="utf-8",
            )
            (root / ".env").write_text("API_SECRET=super-secret-value\n", encoding="utf-8")
            usage = scan_env_usage(root)
            self.assertFalse(usage["values_read"])
            self.assertIn("API_SECRET", usage["env_names_referenced"])
            self.assertIn("NEXT_PUBLIC_API_SECRET", usage["client_exposed_sensitive_names"])
            # Ensure a raw .env value never appears in the evidence blob.
            blob = json.dumps(usage)
            self.assertNotIn("super-secret-value", blob)
            result = audit_env_usage_hygiene(
                "demo-secrets",
                root=root,
                surface="test",
            )
            self.assertEqual(result.status, "fail")
            self.assertFalse(result.evidence["info"]["values_read"])

    def test_env_patterns_cover_multiple_stacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            samples = {
                "a.py": "os.getenv('PY_TOKEN')\nenviron['DJANGO_SECRET']\nenv('ENVIRONS_KEY')\n",
                "a.ts": "import.meta.env.VITE_API_URL\nBun.env.BUN_SECRET\nDeno.env.get('DENO_KEY')\n",
                "A.java": '@Value("${SPRING_DB_PASSWORD}")\nSystem.getenv("JAVA_TOKEN");\n',
                "a.go": 'os.Getenv("GO_API_KEY")\nvar _ struct { X string `env:"GO_ENV_TAG"` }\n',
                "a.rb": "ENV.fetch('RUBY_SECRET')\nENV['RUBY_TOKEN']\n",
                "a.php": "env('LARAVEL_KEY');\n$_ENV['PHP_TOKEN'];\n",
                "a.rs": 'env::var("RUST_SECRET")\n',
                "a.swift": 'ProcessInfo.processInfo.environment["SWIFT_KEY"]\n',
                "a.dart": 'String.fromEnvironment("DART_KEY")\n',
                "a.ex": 'System.get_env("ELIXIR_KEY")\n',
                "Dockerfile": "ENV DOCKER_TOKEN=placeholder\nARG BUILD_SECRET\n",
                "deploy.yml": "value: ${{ secrets.GH_SECRET }}\nenv:\n  CI_TOKEN: x\n",
                "main.tf": 'env("TF_TOKEN")\n',
            }
            for name, body in samples.items():
                (root / name).write_text(body, encoding="utf-8")
            usage = scan_env_usage(root)
            self.assertGreaterEqual(usage["pattern_catalog_size"], 40)
            expected = {
                "PY_TOKEN",
                "VITE_API_URL",
                "SPRING_DB_PASSWORD",
                "GO_API_KEY",
                "RUBY_SECRET",
                "LARAVEL_KEY",
                "RUST_SECRET",
                "SWIFT_KEY",
                "DART_KEY",
                "ELIXIR_KEY",
                "DOCKER_TOKEN",
                "GH_SECRET",
                "TF_TOKEN",
            }
            found = set(usage["env_names_referenced"])
            missing = expected - found
            self.assertFalse(missing, f"missing names: {missing}; hits={usage['pattern_hits']}")

    def test_redact_secrets(self) -> None:
        sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb AKIAIOSFODNN7EXAMPLE"
        out = redact(sample)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", out)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
        self.assertIn("[REDACTED]", out)

    def test_angular_environment_and_ng_app(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_dir = root / "src" / "environments"
            env_dir.mkdir(parents=True)
            (env_dir / "environment.ts").write_text(
                "export const environment = {\n"
                "  production: false,\n"
                "  apiUrl: 'https://example.invalid',\n"
                "  firebaseApiKey: 'placeholder',\n"
                "};\n",
                encoding="utf-8",
            )
            (root / "app.component.ts").write_text(
                "import { environment } from '../environments/environment';\n"
                "const url = environment.apiUrl;\n"
                "const key = process.env.NG_APP_SECRET_TOKEN;\n",
                encoding="utf-8",
            )
            usage = scan_env_usage(root)
            self.assertIn("apiUrl", usage["env_names_referenced"])
            self.assertIn("firebaseApiKey", usage["env_names_referenced"])
            self.assertIn("NG_APP_SECRET_TOKEN", usage["env_names_referenced"])
            self.assertIn("firebaseApiKey", usage["client_exposed_sensitive_names"])
            self.assertIn("NG_APP_SECRET_TOKEN", usage["client_exposed_sensitive_names"])
            self.assertGreater(usage["pattern_hits"].get("angular_environment_ts_key", 0), 0)

    def test_popular_stacks_sveltekit_nuxt_prisma_firebase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "+page.svelte").write_text(
                "import { PUBLIC_API_SECRET } from '$env/static/public';\n"
                "import { DB_PASSWORD } from '$env/static/private';\n",
                encoding="utf-8",
            )
            (root / "nuxt.config.ts").write_text(
                "export default defineNuxtConfig({\n"
                "  runtimeConfig: { apiSecret: '', public: { apiBase: '' } },\n"
                "})\n"
                "const x = useRuntimeConfig().public.stripeSecret\n"
                "const y = process.env.NUXT_PUBLIC_TOKEN\n",
                encoding="utf-8",
            )
            (root / "schema.prisma").write_text(
                'datasource db {\n  url = env("DATABASE_URL")\n}\n',
                encoding="utf-8",
            )
            (root / "functions.ts").write_text(
                "import { defineString, defineSecret } from 'firebase-functions/params';\n"
                "defineString('API_HOST');\ndefineSecret('STRIPE_SECRET');\n"
                "const z = c.env.HONO_API_KEY;\n"
                "value: ${env:SERVERLESS_TOKEN}\n",
                encoding="utf-8",
            )
            usage = scan_env_usage(root)
            found = set(usage["env_names_referenced"])
            for name in (
                "PUBLIC_API_SECRET",
                "DB_PASSWORD",
                "DATABASE_URL",
                "API_HOST",
                "STRIPE_SECRET",
                "HONO_API_KEY",
                "SERVERLESS_TOKEN",
                "NUXT_PUBLIC_TOKEN",
                "stripeSecret",
            ):
                self.assertIn(name, found, f"missing {name}; hits={usage['pattern_hits']}")
            self.assertIn("PUBLIC_API_SECRET", usage["client_exposed_sensitive_names"])
            self.assertIn("NUXT_PUBLIC_TOKEN", usage["client_exposed_sensitive_names"])
            self.assertIn("stripeSecret", usage["client_exposed_sensitive_names"])
            self.assertNotIn("DB_PASSWORD", usage["client_exposed_sensitive_names"])

    def test_unrecognized_env_api_escalates_to_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Keyword present, but no catalog name-capture pattern matches this line.
            (root / "legacy.py").write_text(
                "client = VendorSdk()  # wraps getenv for ACME_SERVICE_TOKEN\n"
                "client.bootstrap_environ()\n",
                encoding="utf-8",
            )
            usage = scan_env_usage(root)
            self.assertGreater(usage["unrecognized_env_candidates_count"], 0)
            self.assertTrue(usage["agent_followup"]["required"])
            cand = usage["unrecognized_env_candidates"][0]
            self.assertEqual(cand["path"], "legacy.py")
            self.assertIn("agent_action", cand)
            result = audit_env_usage_hygiene("x-secrets", root=root, surface="test")
            self.assertEqual(result.status, "gap")
            self.assertTrue(result.evidence["info"]["agent_followup"]["required"])
            self.assertNotIn("super-secret", json.dumps(result.evidence))

    def test_evaluate_flags_ignores_info_counts(self) -> None:
        result = evaluate_flags(
            "demo",
            ok_signals={"readable": True},
            warn_signals={"bad": False},
            fail_signals={},
            info={"iam_users": 42, "note": "context"},
            summary_pass="ok",
            summary_gap="gap",
        )
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["info"]["iam_users"], 42)

    def test_handlers_load_for_cloudflare_and_digitalocean(self) -> None:
        for pid in ("cloudflare", "digitalocean"):
            handlers, err = _load_handlers(pid)
            self.assertIsNone(err, err)
            self.assertGreaterEqual(len(handlers), 6, pid)

    def test_skipped_by_user_marks_all_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "cloudflare"
            summary = collect_platform(
                "cloudflare",
                out,
                offline=True,
                scan_root=ROOT,
                user_decision="skipped_by_user",
            )
            self.assertTrue(all(s == "skipped_by_user" for s in summary["statuses"].values()))
            access = json.loads((out / "access.json").read_text(encoding="utf-8"))
            self.assertEqual(access.get("user_decision"), "skipped_by_user")

    def test_cloudflare_without_api_token_reads_is_tooling_incomplete(self) -> None:
        from collectors.base import reset_collector_context, set_collector_context

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "cloudflare"
            handlers, err = _load_handlers("cloudflare")
            self.assertIsNone(err)
            profile = json.loads(
                (ROOT / "registry" / "platforms" / "cloudflare.json").read_text(encoding="utf-8")
            )
            set_collector_context(scan_root=ROOT, allow_api_token_reads=False)
            try:
                result = handlers["cloudflare-encryption-tls"](profile, True)
                self.assertEqual(result.status, "tooling_incomplete")
                self.assertEqual(result.evidence.get("api_token_reads"), "disabled")
                follow = (result.evidence.get("agent_followup") or {})
                self.assertTrue(follow.get("required"))
                self.assertEqual(follow.get("kind"), "mcp_deepen")
            finally:
                reset_collector_context()
            summary = collect_platform("cloudflare", out, offline=True, scan_root=ROOT)
            self.assertTrue(
                all(s in {"not_collected", "skipped_by_user"} for s in summary["statuses"].values())
            )
            access = json.loads((out / "access.json").read_text(encoding="utf-8"))
            self.assertEqual(access.get("api_token_reads"), "disabled")

    def test_allow_api_token_reads_mirrors_across_flat_and_package_base(self) -> None:
        """Regression: script-style ``base`` vs ``collectors.base`` must share the flag."""
        import collectors.base as pkg_base
        from collectors.base import reset_collector_context

        collectors_dir = str(ROOT / "collectors")
        if collectors_dir not in sys.path:
            sys.path.insert(0, collectors_dir)
        flat_base = importlib.import_module("base")
        # Regression: flat ``base`` and ``collectors.base`` must be distinct modules.
        self.assertIsNot(flat_base, pkg_base)

        reset_collector_context()
        try:
            flat_base.set_collector_context(scan_root=ROOT, allow_api_token_reads=True)
            self.assertTrue(flat_base.api_token_reads_allowed())
            self.assertTrue(pkg_base.api_token_reads_allowed())

            profile = json.loads(
                (ROOT / "registry" / "platforms" / "cloudflare.json").read_text(encoding="utf-8")
            )
            # Handler always imports collectors.base — must see the mirrored flag.
            handlers, err = _load_handlers("cloudflare")
            self.assertIsNone(err)
            # Without a real token the API call fails, but status must not claim disabled.
            result = handlers["cloudflare-encryption-tls"](profile, True)
            self.assertNotEqual(result.evidence.get("api_token_reads"), "disabled")
            self.assertEqual(result.evidence.get("api_token_reads"), "enabled")
        finally:
            reset_collector_context()
            if hasattr(flat_base, "reset_collector_context"):
                flat_base.reset_collector_context()

    def test_digitalocean_app_platform_like_skips_droplet_gaps(self) -> None:
        from collectors import digitalocean as do
        from collectors.base import reset_collector_context, set_collector_context

        profile = json.loads(
            (ROOT / "registry" / "platforms" / "digitalocean.json").read_text(encoding="utf-8")
        )

        def fake_json(cmd: str):
            if "droplet list" in cmd:
                return []
            if "apps list" in cmd:
                return [{"id": "app-1", "region": "nyc"}]
            if "databases list" in cmd:
                return [{"id": "db-1", "engine": "pg", "status": "online", "region": {"slug": "nyc1"}}]
            if "firewall list" in cmd:
                return []
            if "snapshot list" in cmd:
                return []
            if "ssh-key list" in cmd:
                return []
            if "account get" in cmd:
                return {"email": "r***@example.com"}
            if "monitoring alert" in cmd:
                return []
            return None

        set_collector_context(scan_root=ROOT, offline=False)
        try:
            original = do._json
            do._json = fake_json  # type: ignore[assignment]
            try:
                net = do.HANDLERS["digitalocean-network-exposure"](profile, True)
                self.assertEqual(net.status, "not_applicable")
                self.assertEqual(net.evidence.get("stack_heuristic"), "app_platform_like")
                backup = do.HANDLERS["digitalocean-backup-retention"](profile, True)
                self.assertIn(backup.status, {"not_applicable", "needs_manual"})
                access = do.HANDLERS["digitalocean-access-review"](profile, True)
                self.assertEqual(access.status, "pass")
            finally:
                do._json = original  # type: ignore[assignment]
        finally:
            reset_collector_context()

    def test_resolve_local_bin_ignores_node_modules_by_default(self) -> None:
        from collectors.base import reset_collector_context, resolve_local_bin, set_collector_context

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            fake = bin_dir / "wrangler"
            fake.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            fake.chmod(0o755)
            set_collector_context(scan_root=root)
            try:
                resolved = resolve_local_bin("wrangler")
                if resolved is not None:
                    self.assertNotEqual(Path(resolved).resolve(), fake.resolve())
            finally:
                reset_collector_context()

    def test_resolve_local_bin_opt_in_trust_repo(self) -> None:
        from collectors.base import reset_collector_context, resolve_local_bin, set_collector_context

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            fake = bin_dir / "wrangler"
            fake.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            fake.chmod(0o755)
            set_collector_context(scan_root=root, trust_repo_local_bin=True)
            try:
                resolved = resolve_local_bin("wrangler")
                self.assertIsNotNone(resolved)
                self.assertEqual(Path(resolved).resolve(), fake.resolve())
            finally:
                reset_collector_context()

    def test_guess_names_never_includes_rhs_secret_values(self) -> None:
        from collectors.env_usage import _guess_names_from_line

        line = 'PASSWORD = "my_super_secret_value"\n'
        guesses = _guess_names_from_line(line)
        blob = " ".join(guesses).lower()
        self.assertNotIn("my_super_secret_value", blob)
        self.assertNotIn("super_secret", blob)

    def test_platform_id_rejects_traversal(self) -> None:
        from collectors.platform_ids import InvalidPlatformIdError, validate_platform_id
        from collectors.runner import ROOT, collect_platform

        with self.assertRaises(InvalidPlatformIdError):
            validate_platform_id("../cloudflare", ROOT)
        with self.assertRaises(InvalidPlatformIdError):
            validate_platform_id("../../etc/passwd", ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            summary = collect_platform("../cloudflare", Path(tmp) / "out", offline=True)
            self.assertIn("error", summary)
            self.assertEqual(summary["checks"], [])


if __name__ == "__main__":
    unittest.main()
