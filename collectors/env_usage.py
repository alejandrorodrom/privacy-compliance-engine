"""Audit environment-variable *usage* without reading secret values.

Collects identifier names and exposure leads from the target repository
(and optional names-only platform inventory). Never opens `.env` contents,
never calls GetSecretValue / env dumps that return values, and never reads
the collector process environment.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Iterable

from .base import CheckResult, evaluate_flags, gap

SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "coverage",
    ".next",
    "target",
    "vendor",
    "audit-runs",
    "privacy-audit",
    "security-audit",
    ".cursor",
    ".agents",
    ".turbo",
    ".nuxt",
    ".output",
    "Pods",
    "DerivedData",
}

SCAN_SUFFIXES = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".vue",
    ".svelte",
    ".go",
    ".java",
    ".kt",
    ".kts",
    ".scala",
    ".rb",
    ".php",
    ".cs",
    ".fs",
    ".rs",
    ".swift",
    ".m",
    ".mm",
    ".yml",
    ".yaml",
    ".json",
    ".jsonc",
    ".toml",
    ".tf",
    ".hcl",
    ".md",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".bat",
    ".cmd",
    ".xml",
    ".properties",
    ".gradle",
    ".groovy",
    ".nim",
    ".ex",
    ".exs",
    ".erl",
    ".hrl",
    ".clj",
    ".cljs",
    ".rake",
    ".pl",
    ".pm",
    ".r",
    ".jl",
    ".dart",
    ".lua",
    ".zig",
    ".nix",
    ".prisma",
}

SPECIAL_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.local.example",
    "dockerfile",
    "dockerfile.dev",
    "dockerfile.prod",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "procfile",
    "wrangler.toml",
    "vercel.json",
    "netlify.toml",
    "fly.toml",
    "render.yaml",
    "schema.prisma",
    "serverless.yml",
    "serverless.yaml",
    "nuxt.config.ts",
    "nuxt.config.js",
    "nuxt.config.mjs",
    "svelte.config.js",
    "svelte.config.ts",
    "firebase.json",
    "app.json",
    "firebase.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "nuxt.config.ts",
    "nuxt.config.js",
    "astro.config.mjs",
    "vite.config.ts",
    "vite.config.js",
    "svelte.config.js",
    "remix.config.js",
    "angular.json",
    "application.properties",
    "application.yml",
    "application.yaml",
    "appsettings.json",
    "appsettings.development.json",
    "appsettings.production.json",
}

# Capture env *names* only (group 1). Patterns must not consume secret values.
_NAME_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # --- Node / Bun / Deno / browsers tooling ---
    ("node_process_env_dot", re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)")),
    (
        "node_process_env_idx",
        re.compile(r"\bprocess\.env\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"),
    ),
    ("bun_env_dot", re.compile(r"\bBun\.env\.([A-Za-z_][A-Za-z0-9_]*)")),
    (
        "bun_env_idx",
        re.compile(r"\bBun\.env\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"),
    ),
    (
        "deno_env_get",
        re.compile(r"""Deno\.env\.(?:get|set|has|delete)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    ("import_meta_env_dot", re.compile(r"\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)")),
    (
        "import_meta_env_idx",
        re.compile(r"\bimport\.meta\.env\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"),
    ),
    # --- NestJS / @nestjs/config ---
    (
        "nestjs_config_get",
        re.compile(
            r"""config(?:Service)?\.(?:get|getOrThrow)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""
        ),
    ),
    # --- Angular (classic environments/*.ts + ngx-env NG_APP_*) ---
    (
        "angular_environment_access",
        re.compile(r"\benvironment\.([A-Za-z_][A-Za-z0-9_]*)"),
    ),
    (
        "angular_ngx_env_process",
        re.compile(r"\bprocess\.env\.(NG_APP_[A-Za-z0-9_]*)"),
    ),
    (
        "angular_ngx_env_meta",
        re.compile(r"\bimport\.meta\.env\.(NG_APP_[A-Za-z0-9_]*)"),
    ),
    (
        "angular_ngx_env_idx",
        re.compile(
            r"""(?:process\.env|import\.meta\.env)\[\s*[`'\"]((?:NG_APP_)[A-Za-z0-9_]*)[`'\"]\s*\]"""
        ),
    ),
    # --- SvelteKit: named imports handled specially in scan_env_usage ---
    # --- Nuxt (runtimeConfig / useRuntimeConfig / NUXT_*) ---
    (
        "nuxt_runtime_config_public",
        re.compile(
            r"""(?:useRuntimeConfig\(\)\s*\.public|runtimeConfig\.public)\.([A-Za-z_][A-Za-z0-9_]*)"""
        ),
    ),
    (
        "nuxt_runtime_config",
        re.compile(
            r"""(?:useRuntimeConfig\(\)|runtimeConfig)\.(?!public\b)([A-Za-z_][A-Za-z0-9_]*)"""
        ),
    ),
    (
        "nuxt_process_public",
        re.compile(r"\bprocess\.env\.(NUXT_PUBLIC_[A-Za-z0-9_]*)"),
    ),
    (
        "nuxt_process_private",
        re.compile(r"\bprocess\.env\.(NUXT_(?!PUBLIC_)[A-Za-z0-9_]*)"),
    ),
    # --- Remix / React Router helper ---
    (
        "remix_get_env",
        re.compile(r"""\bgetEnv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- Hono / edge request bindings ---
    (
        "hono_c_env",
        re.compile(r"\bc\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    ),
    # --- Prisma schema ---
    (
        "prisma_env",
        re.compile(r"""\benv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- Firebase Functions v2 params ---
    (
        "firebase_define_param",
        re.compile(
            r"""define(?:String|Secret|Int|Float|Boolean)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    # --- Serverless Framework ---
    (
        "serverless_env_ref",
        re.compile(r"""\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}"""),
    ),
    # --- Ansible ---
    (
        "ansible_lookup_env",
        re.compile(
            r"""lookup\(\s*[`'\"]env[`'\"]\s*,\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    # --- Next.js next.config env: { KEY: process.env.... } ---
    (
        "next_config_env_key",
        re.compile(
            r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*process\.env\.[A-Za-z_]"""
        ),
    ),
    # --- Compose mapping style: KEY: value (require underscore → env-like) ---
    (
        "compose_env_map_key",
        re.compile(
            r"""(?m)^\s+([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\s*:\s*(?:['\"$]|[^#\s])"""
        ),
    ),
    # --- Python ---
    (
        "python_environ_idx",
        re.compile(r"""(?:os\.)?environ\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"""),
    ),
    (
        "python_getenv",
        re.compile(r"""(?:os\.)?getenv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "python_environ_get",
        re.compile(r"""(?:os\.)?environ\.get\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "python_environ_setdefault",
        re.compile(
            r"""(?:os\.)?environ\.setdefault\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    # --- django-environ / environs / python-decouple ---
    (
        "python_env_helper",
        re.compile(
            r"""(?:env|environ|config)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    (
        "python_decouple_config",
        re.compile(r"""config\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "pydantic_env_alias",
        re.compile(
            r"""(?:validation_alias|alias)\s*=\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    (
        "pydantic_Field_env",
        re.compile(r"""Field\([^)]*env\s*=\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- Go ---
    (
        "go_getenv",
        re.compile(r"""os\.(?:Getenv|LookupEnv|Setenv|Unsetenv)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "go_envconfig_tag",
        re.compile(r"""\benv(?:config)?\s*:\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "go_struct_env_tag",
        re.compile(r"""\benv:"([A-Za-z_][A-Za-z0-9_]*)"""),
    ),
    # --- Java / Kotlin / Scala / Spring ---
    (
        "java_system_getenv",
        re.compile(r"""System\.getenv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""),
    ),
    (
        "java_system_getenv_map",
        re.compile(r"""System\.getenv\(\)\.get(?:OrDefault)?\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""),
    ),
    (
        "java_system_property",
        re.compile(r"""System\.(?:getProperty|setProperty)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""),
    ),
    (
        "spring_value",
        re.compile(r"""@Value\(\s*[`'\"]\$\{([A-Za-z_][A-Za-z0-9_.]*?)(?::[^}]*)?\}[`'\"]"""),
    ),
    (
        "spring_env_get",
        re.compile(
            r"""(?:environment|env)\.get(?:Required)?Property\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""
        ),
    ),
    (
        "micronaut_property",
        re.compile(r"""@Property\(\s*name\s*=\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""),
    ),
    (
        "quarkus_config_property",
        re.compile(r"""@ConfigProperty\(\s*name\s*=\s*[`'\"]([A-Za-z_][A-Za-z0-9_.]*)[`'\"]"""),
    ),
    # --- .NET ---
    (
        "dotnet_get_env",
        re.compile(
            r"""Environment\.GetEnvironmentVariable\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    (
        "dotnet_config_idx",
        re.compile(
            r"""(?:Configuration|configuration|config)\s*\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_:]*)[`'\"]\s*\]"""
        ),
    ),
    (
        "dotnet_get_section",
        re.compile(
            r"""Get(?:Value|Section)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_:]*)[`'\"]"""
        ),
    ),
    # --- Ruby ---
    (
        "ruby_env_idx",
        re.compile(r"""ENV\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"""),
    ),
    (
        "ruby_env_fetch",
        re.compile(r"""ENV\.fetch\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- PHP / Laravel / Symfony ---
    (
        "php_getenv",
        re.compile(r"""getenv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "php_env_superglobal",
        re.compile(r"""\$_(?:ENV|SERVER)\s*\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"""),
    ),
    (
        "laravel_env",
        re.compile(r"""(?:env|Env::get)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "symfony_env",
        re.compile(r"""%env\((?:[^:)]+:)*([A-Za-z_][A-Za-z0-9_]*)\)%"""),
    ),
    # --- Rust ---
    (
        "rust_env_var",
        re.compile(r"""(?:std::)?env::(?:var|var_os)\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "rust_dotenvy",
        re.compile(r"""dotenvy?::var\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- Swift / Apple ---
    (
        "swift_process_info_env",
        re.compile(
            r"""ProcessInfo\.processInfo\.environment\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"""
        ),
    ),
    # --- Dart / Flutter ---
    (
        "dart_string_from_env",
        re.compile(r"""String\.fromEnvironment\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "dart_bool_from_env",
        re.compile(r"""bool\.fromEnvironment\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "dart_platform_env",
        re.compile(r"""Platform\.environment\[\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\]"""),
    ),
    # --- Elixir ---
    (
        "elixir_system_get_env",
        re.compile(r"""System\.get_env\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "elixir_system_fetch_env",
        re.compile(
            r"""System\.fetch_env!?\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""
        ),
    ),
    # --- Perl ---
    (
        "perl_env",
        re.compile(r"""\$ENV\{\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]\s*\}"""),
    ),
    # --- Lua ---
    (
        "lua_os_getenv",
        re.compile(r"""os\.getenv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- C / POSIX (best-effort) ---
    (
        "c_getenv",
        re.compile(r"""\bgetenv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    # --- Shell ---
    (
        "shell_brace_env",
        re.compile(r"""\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}"""),
    ),
    (
        "shell_export_name",
        re.compile(r"""(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)="""),
    ),
    # --- Docker / Compose / Kubernetes ---
    (
        "dockerfile_env",
        re.compile(r"""(?im)^\s*ENV\s+([A-Za-z_][A-Za-z0-9_]*)="""),
    ),
    (
        "dockerfile_env_space",
        re.compile(r"""(?im)^\s*ENV\s+([A-Za-z_][A-Za-z0-9_]*)\s+\S+"""),
    ),
    (
        "dockerfile_arg",
        re.compile(r"""(?im)^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=|$)"""),
    ),
    (
        "compose_env_key",
        re.compile(r"""(?m)^\s*-\s*([A-Za-z_][A-Za-z0-9_]*)="""),
    ),
    (
        "k8s_env_name",
        re.compile(r"""(?im)^\s*-\s*name:\s*([A-Za-z_][A-Za-z0-9_]*)\s*$"""),
    ),
    (
        "k8s_secret_key_ref",
        re.compile(r"""(?im)secretKeyRef:[\s\S]{0,80}?key:\s*([A-Za-z_][A-Za-z0-9_]*)"""),
    ),
    (
        "k8s_configmap_key_ref",
        re.compile(r"""(?im)configMapKeyRef:[\s\S]{0,80}?key:\s*([A-Za-z_][A-Za-z0-9_]*)"""),
    ),
    # --- Terraform / Pulumi / Ansible hints ---
    (
        "tf_env_func",
        re.compile(r"""\benv\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]"""),
    ),
    (
        "pulumi_config_require",
        re.compile(r"""config\.(?:require|get)(?:Secret)?\(\s*[`'\"]([A-Za-z_][A-Za-z0-9_:-]*)[`'\"]"""),
    ),
    # --- GitHub Actions / CI ---
    (
        "gha_env_context",
        re.compile(r"""\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"""),
    ),
    (
        "gha_secrets_context",
        re.compile(r"""\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"""),
    ),
    (
        "gha_vars_context",
        re.compile(r"""\$\{\{\s*vars\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"""),
    ),
    # --- Cloudflare Workers / wrangler ---
    (
        "cf_env_binding",
        re.compile(r"""\benv\.([A-Za-z_][A-Za-z0-9_]*)\b"""),
    ),
    # --- Mobile / Expo ---
    (
        "expo_extra_env",
        re.compile(r"""Constants\.expoConfig\.extra\.([A-Za-z_][A-Za-z0-9_]*)"""),
    ),
    (
        "react_native_config_import",
        re.compile(
            r"""from\s+['\"]react-native-config['\"][\s\S]{0,200}?Config\.([A-Za-z_][A-Za-z0-9_]*)"""
        ),
    ),
]

_SENSITIVE_NAME = re.compile(
    r"(?i)(secret|token|password|passwd|private|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|service[_-]?role|private[_-]?key|credential|bearer|"
    r"auth|connection[_-]?string|private[_-]?key|signing[_-]?key)"
)

# Client-bundle / public prefixes that make sensitive names high risk.
# Angular/ngx-env uses NG_APP_* (build-time, typically shipped to the browser bundle).
_CLIENT_EXPOSED = re.compile(
    r"^(?:"
    r"NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|NUXT_|GATSBY_|"
    r"EXPO_PUBLIC_|ASTRO_PUBLIC_|NG_APP_|"
    r"PUBLIC_ENV_|CLIENT_|BROWSER_|SOLID_PUBLIC_|REMIX_PUBLIC_"
    r")"
)

# Broad keywords for agent escalation when a precise catalog pattern missed the API.
_HEURISTIC_ENV_HINT = re.compile(
    r"(?i)(?:"
    r"\bgetenv\b|\benviron\b|\bprocess\.env\b|\bimport\.meta\.env\b|\bBun\.env\b|\bDeno\.env\b|"
    r"\bSystem\.getenv\b|\bGetEnvironmentVariable\b|\bENV\b|\bENV\.fetch\b|"
    r"\bsecretKeyRef\b|\bconfigMapKeyRef\b|\bfromEnvironment\b|\bget_env\b|\bLookupEnv\b|"
    r"\bdotenv\b|\bload_dotenv\b|\benv_file\b|\bEnvironmentVariable\b|\benv::var\b|"
    r"\bos\.Getenv\b|\b%env\(|\bdotenvy\b|\bgodotenv\b|\bviper\.|cleanenv\b|"
    r"\bIConfiguration\b|\bConfigurationManager\b|\b@Value\b|\b@ConfigProperty\b|"
    r"\bNEXT_PUBLIC_|\bVITE_|\bEXPO_PUBLIC_|\bNUXT_PUBLIC_|\bREACT_APP_|\bGATSBY_|"
    r"\bNG_APP_|\benvironments/environment\b|\benvironment\.(?:production|api|firebase)\b|"
    r"\bfileReplacements\b|\bngx-env\b|"
    r"\$env/(?:static|dynamic)/|useRuntimeConfig|runtimeConfig\.|loadEnv\(|"
    r"define(?:String|Secret|Int|Float|Boolean)\(|c\.env\.|schema\.prisma|\benv\(\""
    r")"
)

_QUOTED_ENVISH_NAME = re.compile(
    r"""[`'\"]([A-Za-z_][A-Za-z0-9_]{1,80})[`'\"]"""
)

# Names that are almost always noise in shell/${} scans.
_SHELL_NOISE = {
    "PWD",
    "HOME",
    "USER",
    "PATH",
    "SHELL",
    "LANG",
    "TERM",
    "TMPDIR",
    "OLDPWD",
    "HOSTNAME",
    "UID",
    "EUID",
    "PPID",
    "RANDOM",
    "SECONDS",
    "LINENO",
    "IFS",
    "OPTARG",
    "OPTIND",
    "REPLY",
    "BASH",
    "BASH_VERSION",
    "ZSH_VERSION",
    "0",
    "1",
    "2",
    "3",
}


def _iter_files(root: Path) -> Iterable[Path]:
    for dirpath_str, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        base = Path(dirpath_str)
        for name in filenames:
            path = base / name
            lower = name.lower()
            # Never open real dotenv files (may contain values).
            if lower == ".env" or (
                lower.startswith(".env.")
                and not any(
                    lower.endswith(suf)
                    for suf in (".example", ".sample", ".template", ".local.example")
                )
                and lower
                not in {
                    ".env.example",
                    ".env.sample",
                    ".env.template",
                    ".env.local.example",
                }
            ):
                continue
            if lower in SPECIAL_NAMES or path.suffix.lower() in SCAN_SUFFIXES:
                yield path
            elif lower.startswith("dockerfile"):
                yield path


def _gitignore_covers_env(root: Path) -> bool | None:
    gi = root / ".gitignore"
    if not gi.is_file():
        return None
    try:
        text = gi.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s in {".env", "*.env", ".env*", "**/.env"} or s.startswith(".env"):
            return True
    return False


def _dotenv_example_names(path: Path) -> list[str]:
    """Read only key names from example/sample env templates; discard values."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    names: list[str] = []
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        key = raw.split("=", 1)[0].strip().lstrip("export ").strip()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            names.append(key)
    return names


_ANGULAR_ENV_OBJECT_KEY = re.compile(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:")
_ANGULAR_ENV_NOISE_KEYS = {
    "production",
    "providers",
    "imports",
    "exports",
    "declarations",
    "bootstrap",
    "schemas",
}


def _is_angular_environment_file(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    name = path.name.lower()
    return "environments" in parts and name.startswith("environment") and name.endswith(
        (".ts", ".js", ".mjs")
    )


def _angular_environment_object_keys(text: str) -> list[str]:
    """Extract object keys from Angular environment.ts — names only, discard values."""
    keys: list[str] = []
    for match in _ANGULAR_ENV_OBJECT_KEY.finditer(text):
        key = match.group(1)
        if key in _ANGULAR_ENV_NOISE_KEYS:
            continue
        keys.append(key)
    return keys


_SVELTEKIT_ENV_IMPORT = re.compile(
    r"""import\s*\{([^}]+)\}\s*from\s*['\"]\$env/(?:static|dynamic)/(public|private)['\"]"""
)
_SVELTEKIT_IMPORT_NOISE = {"env", "type", "typeof"}

_COMPOSE_MAP_NOISE = {
    "VERSION",
    "SERVICES",
    "NETWORKS",
    "VOLUMES",
    "CONFIGS",
    "SECRETS",
    "IMAGE",
    "BUILD",
    "PORTS",
    "COMMAND",
    "ENTRYPOINT",
    "RESTART",
    "HOSTNAME",
    "USER",
    "WORKDIR",
    "DEPENDS_ON",
    "DEPLOY",
    "LOGGING",
    "HEALTHCHECK",
    "CAP_ADD",
    "CAP_DROP",
    "PRIVILEGED",
    "READ_ONLY",
    "STDIN_OPEN",
    "TTY",
    "TRUE",
    "FALSE",
    "NULL",
}


def _sveltekit_named_imports(text: str) -> list[tuple[str, bool]]:
    """Return (name, client_exposed) from SvelteKit $env/* named imports."""
    out: list[tuple[str, bool]] = []
    for match in _SVELTEKIT_ENV_IMPORT.finditer(text):
        public = match.group(2) == "public"
        for part in match.group(1).split(","):
            token = part.strip()
            if not token or token.startswith("type "):
                continue
            base = re.split(r"\s+as\s+", token, maxsplit=1)[0].strip()
            if base in _SVELTEKIT_IMPORT_NOISE:
                continue
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", base):
                # Public module always ships to client; PRIVATE names with PUBLIC_ prefix too.
                client = public or base.startswith("PUBLIC_")
                out.append((base, client))
    return out


def _normalize_name(raw: str, *, pattern: str) -> str | None:
    name = raw.strip()
    if not name:
        return None
    # Spring/Nest dotted keys: keep last segment and full key for sensitivity checks.
    if pattern in {"shell_brace_env", "shell_export_name"} and name in _SHELL_NOISE:
        return None
    if pattern == "compose_env_map_key" and name in _COMPOSE_MAP_NOISE:
        return None
    if pattern == "nuxt_runtime_config" and name in {"public", "app", "nitro"}:
        return None
    if pattern in {"cf_env_binding", "hono_c_env"} and name.lower() in {
        "request",
        "waituntil",
        "passthroughonexception",
        "ctx",
        "executionctx",
        "event",
        "platform",
    }:
        return None
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]*", name):
        return None
    return name


def list_env_pattern_catalog() -> list[dict[str, str]]:
    """Public catalog of detection families (for reports / progressive disclosure)."""
    families = [
        {"id": "node", "label": "Node.js / Bun / Deno / import.meta.env / Next.js"},
        {"id": "angular", "label": "Angular environments/*.ts, environment.*, ngx-env NG_APP_*"},
        {"id": "sveltekit", "label": "SvelteKit $env/static|dynamic public|private imports"},
        {"id": "nuxt", "label": "Nuxt useRuntimeConfig / runtimeConfig / NUXT_PUBLIC_*"},
        {"id": "python", "label": "Python os/environ, django-environ, pydantic, FastAPI settings"},
        {"id": "go", "label": "Go os.Getenv / env tags"},
        {"id": "jvm", "label": "Java/Kotlin System.getenv, Spring @Value, Micronaut/Quarkus"},
        {"id": "dotnet", "label": ".NET Environment / IConfiguration / Blazor"},
        {"id": "ruby", "label": "Ruby ENV[] / ENV.fetch / Rails"},
        {"id": "php", "label": "PHP getenv, $_ENV, Laravel env(), Symfony %env()%"},
        {"id": "rust", "label": "Rust env::var / dotenvy"},
        {"id": "apple", "label": "Swift ProcessInfo.environment"},
        {"id": "dart", "label": "Dart/Flutter fromEnvironment / Platform.environment"},
        {"id": "elixir", "label": "Elixir/Phoenix System.get_env / fetch_env"},
        {"id": "prisma", "label": "Prisma schema env(\"...\")"},
        {"id": "firebase", "label": "Firebase Functions defineString/defineSecret"},
        {"id": "serverless", "label": "Serverless Framework ${env:NAME}, Ansible lookup env"},
        {"id": "shell", "label": "Shell ${VAR} / export VAR="},
        {"id": "containers", "label": "Dockerfile ENV/ARG, Compose, Kubernetes env"},
        {"id": "iac_ci", "label": "Terraform env(), Pulumi, GitHub Actions env/secrets/vars"},
        {"id": "edge_mobile", "label": "Cloudflare/Hono env bindings, Expo/RN Config, Remix getEnv"},
        {"id": "agent_escalation", "label": "Unrecognized env-like loci for agent/LLM follow-up"},
    ]
    return families


def _guess_names_from_line(line: str) -> list[str]:
    """Pull quoted identifier-like tokens from the LHS only (never RHS after =/:)."""
    # Only the assignment target / property side — never scan values.
    left = line
    for sep in ("=", ":"):
        if sep in left:
            left = left.split(sep, 1)[0]
            break
    left = left[:120]
    guesses: list[str] = []
    for match in _QUOTED_ENVISH_NAME.finditer(left):
        token = match.group(1)
        if token in _SHELL_NOISE:
            continue
        if len(token) < 2:
            continue
        if (
            token.isupper()
            or "_" in token
            or _CLIENT_EXPOSED.match(token)
            or _SENSITIVE_NAME.search(token)
        ):
            guesses.append(token)
    seen: set[str] = set()
    out: list[str] = []
    for g in guesses:
        if g not in seen:
            seen.add(g)
            out.append(g)
    return out[:8]


def _keyword_hit(line: str) -> str | None:
    match = _HEURISTIC_ENV_HINT.search(line)
    if not match:
        return None
    return match.group(0)


def build_agent_followup(usage: dict[str, Any]) -> dict[str, Any]:
    """Instructions for an agent/LLM when catalog patterns are incomplete."""
    candidates = usage.get("unrecognized_env_candidates") or []
    return {
        "required": bool(candidates)
        or (
            usage.get("dotenv_example_present")
            and usage.get("env_names_count", 0) == 0
        ),
        "policy": [
            "Never read, echo, or store secret values.",
            "Record env *names* and exposure only.",
            "If you find a new access API, propose a regex for collectors/env_usage.py _NAME_PATTERNS (name-capture group 1 only).",
        ],
        "steps": [
            "Open each unrecognized_env_candidates locus (path + line).",
            "Identify the framework/API used to read env/config.",
            "Extract variable *names* only; add them to the audit artifact under platforms/<id>/checks/.",
            "Classify exposure: server-only vs client-bundled (NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_/…).",
            "If the API is missing from the catalog, append a suggested pattern id + regex in the finding notes.",
        ],
        "candidate_count": len(candidates),
        "search_hints": [
            "getenv",
            "environ",
            "process.env",
            "import.meta.env",
            "$env/",
            "useRuntimeConfig",
            "System.getenv",
            "GetEnvironmentVariable",
            "secretKeyRef",
            "fromEnvironment",
            "load_dotenv",
            "%env(",
            "defineSecret",
            "c.env.",
            'env("',
        ],
    }


def scan_env_usage(root: Path, *, max_files: int = 4000) -> dict[str, Any]:
    """Return auditable env-usage signals (names only, no values)."""
    root = root.resolve()
    names: set[str] = set()
    by_pattern: dict[str, int] = {}
    sensitive: set[str] = set()
    client_exposed_sensitive: set[str] = set()
    files_scanned = 0
    # Lines where a precise catalog pattern already extracted a name.
    covered_loci: set[tuple[str, int]] = set()
    unrecognized: list[dict[str, Any]] = []
    env_file_present = any(
        (root / name).is_file()
        for name in (".env", ".env.local", ".env.development", ".env.production")
    )
    example_files = [
        p
        for p in (
            root / ".env.example",
            root / ".env.sample",
            root / ".env.template",
            root / ".env.local.example",
        )
        if p.is_file()
    ]
    for ex in example_files:
        for key in _dotenv_example_names(ex):
            names.add(key)
            if _SENSITIVE_NAME.search(key):
                sensitive.add(key)

    for path in _iter_files(root):
        if files_scanned >= max_files:
            break
        if path.name.lower() in {
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.local.example",
        }:
            files_scanned += 1
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        if len(text) > 200_000:
            text = text[:200_000]
        rel = str(path.relative_to(root))
        lines = text.splitlines()
        line_hit: set[int] = set()
        angular_env_file = _is_angular_environment_file(path)
        if angular_env_file:
            for key in _angular_environment_object_keys(text):
                names.add(key)
                by_pattern["angular_environment_ts_key"] = (
                    by_pattern.get("angular_environment_ts_key", 0) + 1
                )
                # Classic Angular environment.* is file-replaced into the browser bundle.
                if _SENSITIVE_NAME.search(key):
                    sensitive.add(key)
                    client_exposed_sensitive.add(key)
        if "$env/" in text:
            for sk_match in _SVELTEKIT_ENV_IMPORT.finditer(text):
                line_no = text.count("\n", 0, sk_match.start()) + 1
                covered_loci.add((rel, line_no))
                line_hit.add(line_no)
            for key, client in _sveltekit_named_imports(text):
                names.add(key)
                by_pattern["sveltekit_env_named_import"] = (
                    by_pattern.get("sveltekit_env_named_import", 0) + 1
                )
                if _SENSITIVE_NAME.search(key):
                    sensitive.add(key)
                    if client or _CLIENT_EXPOSED.match(key):
                        client_exposed_sensitive.add(key)
        for label, pat in _NAME_PATTERNS:
            for match in pat.finditer(text):
                name = _normalize_name(match.group(1), pattern=label)
                if not name:
                    continue
                line_no = text.count("\n", 0, match.start()) + 1
                covered_loci.add((rel, line_no))
                line_hit.add(line_no)
                leaf = name.split(".")[-1].split(":")[-1]
                names.add(name)
                by_pattern[label] = by_pattern.get(label, 0) + 1
                check_name = (
                    leaf if _CLIENT_EXPOSED.match(leaf) or _SENSITIVE_NAME.search(leaf) else name
                )
                angularish = label.startswith("angular_") or angular_env_file
                nuxt_public = label in {"nuxt_runtime_config_public", "nuxt_process_public"}
                if _SENSITIVE_NAME.search(check_name) or _SENSITIVE_NAME.search(name):
                    sensitive.add(name)
                    if (
                        _CLIENT_EXPOSED.match(name)
                        or _CLIENT_EXPOSED.match(leaf)
                        or angularish
                        or nuxt_public
                    ):
                        client_exposed_sensitive.add(name)

        # Heuristic pass: env-like loci not explained by catalog patterns → agent follow-up.
        for idx, line in enumerate(lines, start=1):
            if idx in line_hit:
                continue
            keyword = _keyword_hit(line)
            if not keyword:
                continue
            if (rel, idx) in covered_loci:
                continue
            guesses = _guess_names_from_line(line)
            unrecognized.append(
                {
                    "path": rel,
                    "line": idx,
                    "keyword": keyword[:80],
                    "guessed_names": guesses,
                    "catalog_miss": True,
                    "values_read": False,
                    "agent_action": (
                        "Inspect this locus; extract env/config *names* only; "
                        "never store values; suggest a catalog regex if API is new."
                    ),
                }
            )
            if len(unrecognized) >= 80:
                break
        if len(unrecognized) >= 80:
            break

    gitignore_ok = _gitignore_covers_env(root)
    usage = {
        "scan_root": str(root),
        "files_scanned": files_scanned,
        "pattern_catalog_size": len(_NAME_PATTERNS),
        "pattern_families": list_env_pattern_catalog(),
        "env_names_referenced": sorted(names)[:300],
        "env_names_count": len(names),
        "sensitive_env_names": sorted(sensitive)[:150],
        "sensitive_env_names_count": len(sensitive),
        "client_exposed_sensitive_names": sorted(client_exposed_sensitive)[:80],
        "pattern_hits": by_pattern,
        "unrecognized_env_candidates": unrecognized,
        "unrecognized_env_candidates_count": len(unrecognized),
        "dotenv_file_present": env_file_present,
        "dotenv_example_present": bool(example_files),
        "gitignore_covers_dotenv": gitignore_ok,
        "values_read": False,
        "note": "Names and usage patterns only — secret values are never read.",
    }
    usage["agent_followup"] = build_agent_followup(usage)
    return usage


def audit_env_usage_hygiene(
    check_id: str,
    *,
    root: Path | None,
    surface: str,
    platform_name_inventory: dict[str, Any] | None = None,
) -> CheckResult:
    """Evaluate env/secret hygiene from usage signals (never values)."""
    if root is None or not root.is_dir():
        return gap(
            check_id,
            "No scan root available for env-usage audit. Pass `--root` to the collector runner.",
            surface=surface,
            values_read=False,
            platform_name_inventory=platform_name_inventory or {},
            agent_followup={
                "required": True,
                "steps": ["Pass --root <repo> and re-run; then investigate unrecognized candidates."],
            },
        )
    usage = scan_env_usage(root)
    platform_name_inventory = platform_name_inventory or {}

    client_leak = bool(usage["client_exposed_sensitive_names"])
    dotenv_unignored = usage["dotenv_file_present"] and usage["gitignore_covers_dotenv"] is False
    has_usage = usage["env_names_count"] > 0 or bool(platform_name_inventory.get("names"))
    needs_agent = bool(usage.get("unrecognized_env_candidates")) or (
        usage.get("dotenv_example_present") and usage.get("env_names_count", 0) == 0
    )

    return evaluate_flags(
        check_id,
        ok_signals={
            "usage_signals_readable": True,
            "has_env_usage_or_inventory": has_usage,
            "gitignore_ok_or_no_dotenv": usage["gitignore_covers_dotenv"] is True
            or not usage["dotenv_file_present"],
            "catalog_coverage_complete": not needs_agent,
        },
        warn_signals={
            "dotenv_present_without_gitignore": dotenv_unignored,
            "sensitive_names_without_example": usage["sensitive_env_names_count"] > 0
            and not usage["dotenv_example_present"],
            "unrecognized_env_api_needs_agent": needs_agent,
        },
        fail_signals={"client_exposed_sensitive_env_names": client_leak},
        info={
            "surface": surface,
            "usage": usage,
            "platform_name_inventory": platform_name_inventory,
            "values_read": False,
            "agent_followup": usage.get("agent_followup"),
        },
        summary_pass=(
            "Env/secret usage is auditable (names/patterns only); "
            "no client-exposed sensitive names detected."
        ),
        summary_gap=(
            "Env usage needs follow-up: hygiene gaps and/or unrecognized env APIs "
            "for agent/LLM investigation (see agent_followup)."
        ),
        summary_fail=(
            "Sensitive env names appear exposed to the client bundle "
            "(e.g. NEXT_PUBLIC_/VITE_ with secret-like names)."
        ),
    )
