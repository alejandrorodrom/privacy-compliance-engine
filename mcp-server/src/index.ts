#!/usr/bin/env node
/**
 * Optional stdio MCP facade over the privacy-compliance engine.
 *
 * This is NOT vendor deepen (Cloudflare/DO/…). Those stay as separate MCPs.
 * This server exposes catalog progressive-disclosure + the same Python scripts
 * the skill runs (inventory, suggest platforms, collectors, evaluate, artifacts).
 *
 * Engine root resolution mirrors scripts/engine_paths.py:
 * PRIVACY_ENGINE_ROOT → PLUGIN_ROOT / CLAUDE_PLUGIN_ROOT → walk from this file.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CATALOG_MARKER = path.join("registry", "catalog.json");

function looksLikeEngine(root: string): boolean {
  return fs.existsSync(path.join(root, CATALOG_MARKER));
}

function resolveEngineRoot(): string {
  for (const key of ["PRIVACY_ENGINE_ROOT", "PLUGIN_ROOT", "CLAUDE_PLUGIN_ROOT"]) {
    const raw = (process.env[key] || "").trim();
    if (!raw) continue;
    const candidate = path.resolve(raw);
    if (looksLikeEngine(candidate)) return candidate;
  }

  // mcp-server/dist → mcp-server → monorepo / plugin root
  const fromDist = path.resolve(__dirname, "..", "..");
  if (looksLikeEngine(fromDist)) return fromDist;

  let cur = path.resolve(__dirname);
  for (let i = 0; i < 8; i++) {
    if (looksLikeEngine(cur)) return cur;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  throw new Error(
    "Could not resolve ENGINE_ROOT. Set PRIVACY_ENGINE_ROOT (or PLUGIN_ROOT) to a tree with registry/catalog.json.",
  );
}

const ENGINE_ROOT = resolveEngineRoot();
const PLATFORM_ID_RE = /^[a-z][a-z0-9_-]{0,63}$/;

function platformsDir(): string {
  return path.resolve(ENGINE_ROOT, "registry", "platforms");
}

/** Validate platform id and confine to registry/platforms/<id>.json (no path traversal). */
function resolvePlatformJson(id: string): { ok: true; abs: string; rel: string } | { ok: false; error: string } {
  if (!PLATFORM_ID_RE.test(id)) {
    return { ok: false, error: "invalid_platform_id" };
  }
  const dir = platformsDir();
  const abs = path.resolve(dir, `${id}.json`);
  const relDir = path.resolve(dir);
  if (!(abs === relDir || abs.startsWith(relDir + path.sep))) {
    return { ok: false, error: "platform_path_escape" };
  }
  if (!fs.existsSync(abs)) {
    return { ok: false, error: "platform_not_found" };
  }
  return { ok: true, abs, rel: path.join("registry", "platforms", `${id}.json`) };
}

/** privacy_inventory.py lives beside the skill in installs, or under skills/ in monorepo/plugin. */
function resolvePrivacyInventoryScript(): string {
  const candidates = [
    path.join(ENGINE_ROOT, "skills", "global-privacy-compliance-auditor", "scripts", "privacy_inventory.py"),
    path.join(ENGINE_ROOT, "scripts", "privacy_inventory.py"),
    // Skill-folder install: <skill>/engine + <skill>/scripts/privacy_inventory.py
    path.join(ENGINE_ROOT, "..", "scripts", "privacy_inventory.py"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return path.resolve(c);
  }
  throw new Error(
    `privacy_inventory.py not found under engine root ${ENGINE_ROOT}. Reinstall the skill/plugin or use a full checkout.`,
  );
}

function engineScript(...parts: string[]): string {
  const full = path.join(ENGINE_ROOT, ...parts);
  if (!fs.existsSync(full)) {
    throw new Error(`Missing engine file: ${full}`);
  }
  return full;
}

function readJson(relOrAbs: string): unknown {
  const full = path.isAbsolute(relOrAbs) ? relOrAbs : path.join(ENGINE_ROOT, relOrAbs);
  return JSON.parse(fs.readFileSync(full, "utf8"));
}

function runPython(scriptAbs: string, args: string[]): { ok: boolean; stdout: string; stderr: string } {
  const proc = spawnSync("python3", [scriptAbs, ...args], {
    encoding: "utf8",
    cwd: ENGINE_ROOT,
    env: {
      ...process.env,
      PRIVACY_ENGINE_ROOT: ENGINE_ROOT,
    },
  });
  return {
    ok: proc.status === 0,
    stdout: proc.stdout || "",
    stderr: proc.stderr || "",
  };
}

function textResult(payload: unknown, isError = false) {
  return {
    content: [{ type: "text" as const, text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) }],
    isError,
  };
}

const server = new McpServer({
  name: "privacy-compliance-mcp",
  version: "1.0.0",
});

server.tool(
  "engine_info",
  "Show resolved engine root and script paths (debug / install layout check).",
  {},
  async () => {
    let inventory = "";
    let inventoryError = "";
    try {
      inventory = resolvePrivacyInventoryScript();
    } catch (err) {
      inventoryError = err instanceof Error ? err.message : String(err);
    }
    return textResult({
      engine_root: ENGINE_ROOT,
      catalog: path.join(ENGINE_ROOT, CATALOG_MARKER),
      write_audit_artifact: path.join(ENGINE_ROOT, "scripts", "write_audit_artifact.py"),
      evaluate_obligations: path.join(ENGINE_ROOT, "scripts", "evaluate_obligations.py"),
      suggest_platforms: path.join(ENGINE_ROOT, "scripts", "suggest_platforms.py"),
      collectors_runner: path.join(ENGINE_ROOT, "collectors", "runner.py"),
      privacy_inventory: inventory || null,
      privacy_inventory_error: inventoryError || null,
      note: "Vendor cloud MCP deepen is separate (Cloudflare/DO/…). This server only wraps the privacy engine.",
    });
  },
);

server.tool(
  "list_catalog",
  "List jurisdiction, framework, and platform catalog stubs (progressive disclosure tier 1).",
  {
    kind: z.enum(["jurisdiction", "framework", "platform", "all"]).optional().default("all"),
  },
  async ({ kind }) => {
    const catalog = readJson(CATALOG_MARKER) as {
      entries: Array<Record<string, unknown>>;
      baseline_frameworks: string[];
      optional_frameworks: string[];
      contribution: { suggest_module_url: string };
      disclaimer: string;
    };
    const entries = catalog.entries.filter((e) => kind === "all" || e.kind === kind);
    const stubs = entries.map((e) => ({
      id: e.id,
      kind: e.kind,
      display_name: e.display_name,
      type: e.type,
      baseline: e.baseline,
      user_label_es: e.user_label_es,
      module_path: e.module_path,
    }));
    return textResult({
      disclaimer: catalog.disclaimer,
      baseline_frameworks: catalog.baseline_frameworks,
      optional_frameworks: catalog.optional_frameworks,
      suggest_module_url: catalog.contribution.suggest_module_url,
      entries: stubs,
    });
  },
);

server.tool(
  "retrieve_module",
  "Retrieve a full jurisdiction or framework module JSON by id.",
  {
    id: z.string(),
  },
  async ({ id }) => {
    const catalog = readJson(CATALOG_MARKER) as {
      entries: Array<{ id: string; module_path: string; kind: string }>;
    };
    const entry = catalog.entries.find((e) => e.id === id);
    if (!entry || entry.kind === "platform") {
      return textResult({ error: "module_not_found", id }, true);
    }
    return textResult(readJson(entry.module_path));
  },
);

server.tool(
  "retrieve_platform_checks",
  "Retrieve platform access profile and checks by platform id.",
  {
    id: z.string().regex(PLATFORM_ID_RE),
  },
  async ({ id }) => {
    const resolved = resolvePlatformJson(id);
    if (!resolved.ok) {
      return textResult({ error: resolved.error, id }, true);
    }
    return textResult(readJson(resolved.rel));
  },
);

server.tool(
  "scan_repository_privacy_signals",
  "Read-only privacy signal scan. Returns identifiers only — never snippets or secret values. Prefer output under <run>/code/privacy_inventory.json.",
  {
    root: z.string().describe("Audited repository root"),
    output: z
      .string()
      .optional()
      .describe("JSON output path (prefer <run>/code/privacy_inventory.json)"),
    run_dir: z
      .string()
      .optional()
      .describe("If set and output omitted, writes <run_dir>/code/privacy_inventory.json"),
  },
  async ({ root, output, run_dir }) => {
    let out = output;
    if (!out && run_dir) {
      out = path.join(run_dir, "code", "privacy_inventory.json");
    }
    if (!out) {
      out = path.join(root, "privacy-audit", "_mcp_scan", "privacy_inventory.json");
    }
    fs.mkdirSync(path.dirname(out), { recursive: true });
    let script: string;
    try {
      script = resolvePrivacyInventoryScript();
    } catch (err) {
      return textResult({ error: "inventory_script_missing", detail: String(err) }, true);
    }
    const result = runPython(script, ["--root", root, "--output", out]);
    if (!result.ok) {
      return textResult({ error: "scan_failed", stderr: result.stderr, stdout: result.stdout }, true);
    }
    const payload = fs.readFileSync(out, "utf8");
    return textResult(payload);
  },
);

server.tool(
  "suggest_platforms",
  "Heuristic platform candidates from repo signals (+ optional read-only CLI probes). Names/patterns only.",
  {
    root: z.string(),
    probe: z.boolean().optional().default(false),
    output: z.string().optional(),
  },
  async ({ root, probe, output }) => {
    const script = engineScript("scripts", "suggest_platforms.py");
    const args = ["--root", root];
    if (probe) args.push("--probe");
    if (output) args.push("--output", output);
    const result = runPython(script, args);
    if (output && result.ok && fs.existsSync(output)) {
      return textResult(fs.readFileSync(output, "utf8"));
    }
    return textResult(
      { ok: result.ok, stdout: result.stdout.trim(), stderr: result.stderr.trim() },
      !result.ok,
    );
  },
);

server.tool(
  "run_platform_collector",
  "Run a mapped platform collector (read-only). Writes under the run's platforms/<id>/ directory.",
  {
    platform: z.string().regex(PLATFORM_ID_RE),
    out: z.string().describe("Output directory, usually <run>/platforms/<id>"),
    root: z.string().optional().describe("Audited repo root for env-usage name scan"),
    offline: z.boolean().optional().default(false),
    user_decision: z.enum(["retry", "skipped_by_user"]).optional(),
    allow_api_token_reads: z
      .boolean()
      .optional()
      .default(false)
      .describe("Opt-in: child CLIs may inherit API tokens; Python never reads values"),
    trust_repo_local_bin: z
      .boolean()
      .optional()
      .default(false)
      .describe("Opt-in: allow node_modules/.bin from the audited repo (off by default)"),
    inventory: z.string().optional(),
  },
  async ({
    platform,
    out,
    root,
    offline,
    user_decision,
    allow_api_token_reads,
    trust_repo_local_bin,
    inventory,
  }) => {
    const resolved = resolvePlatformJson(platform);
    if (!resolved.ok) {
      return textResult({ error: resolved.error, platform }, true);
    }
    const script = engineScript("collectors", "runner.py");
    fs.mkdirSync(out, { recursive: true });
    const args = ["--platform", platform, "--out", out];
    if (root) args.push("--root", root);
    if (offline) args.push("--offline");
    if (user_decision) args.push("--user-decision", user_decision);
    if (allow_api_token_reads) args.push("--allow-api-token-reads");
    if (trust_repo_local_bin) args.push("--trust-repo-local-bin");
    if (inventory) args.push("--inventory", inventory);
    const result = runPython(script, args);
    return textResult(
      { ok: result.ok, stdout: result.stdout.trim(), stderr: result.stderr.trim(), out },
      !result.ok,
    );
  },
);

server.tool(
  "evaluate_obligations",
  "Draft findings from inventory + module coverage into the run directory (required before report assembly).",
  {
    run_dir: z.string(),
    root: z.string().optional(),
    inventory: z.string().optional(),
    no_merge: z.boolean().optional().default(false),
  },
  async ({ run_dir, root, inventory, no_merge }) => {
    const script = engineScript("scripts", "evaluate_obligations.py");
    const args = ["--run-dir", run_dir];
    if (root) args.push("--root", root);
    if (inventory) args.push("--inventory", inventory);
    if (no_merge) args.push("--no-merge");
    const result = runPython(script, args);
    return textResult(
      { ok: result.ok, stdout: result.stdout.trim(), stderr: result.stderr.trim() },
      !result.ok,
    );
  },
);

server.tool(
  "write_audit_artifact",
  "Create or finalize audit artifacts under the audited repo (privacy-audit/<run_id>/). Landing compliance-report.* at run root; frameworks/ for detail. No secrets.",
  {
    action: z.enum(["init", "finalize"]),
    mode: z.enum(["jurisdiction", "global_standards", "combined"]).optional(),
    modules: z.string().optional().describe("Comma-separated jurisdiction module ids"),
    frameworks: z.string().optional(),
    framework_report_mode: z.enum(["touched", "full"]).optional(),
    report_locale: z.string().optional().describe("Chat locale, e.g. es, en, pt-BR"),
    scope: z.string().optional(),
    environment: z.string().optional(),
    run_dir: z.string().optional(),
    target: z.string().optional(),
    out: z.string().optional(),
  },
  async ({
    action,
    mode,
    modules,
    frameworks,
    framework_report_mode,
    report_locale,
    scope,
    environment,
    run_dir,
    target,
    out,
  }) => {
    const script = engineScript("scripts", "write_audit_artifact.py");
    const args: string[] = [action];
    if (action === "init") {
      args.push("--mode", mode || "global_standards");
      if (modules) args.push("--modules", modules);
      if (frameworks) args.push("--frameworks", frameworks);
      if (framework_report_mode) args.push("--framework-report-mode", framework_report_mode);
      if (report_locale) args.push("--report-locale", report_locale);
      if (scope) args.push("--scope", scope);
      if (environment) args.push("--environment", environment);
      if (out) args.push("--out", out);
      else if (target) args.push("--target", target);
    } else if (action === "finalize") {
      if (!run_dir) {
        return textResult({ error: "run_dir_required" }, true);
      }
      args.push("--run-dir", run_dir);
    }
    const result = runPython(script, args);
    return textResult(
      { ok: result.ok, stdout: result.stdout.trim(), stderr: result.stderr.trim() },
      !result.ok,
    );
  },
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
