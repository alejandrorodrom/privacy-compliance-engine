#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");

function readJson(rel: string): unknown {
  const full = path.join(REPO_ROOT, rel);
  return JSON.parse(fs.readFileSync(full, "utf8"));
}

function runPython(scriptRel: string, args: string[]): { ok: boolean; stdout: string; stderr: string } {
  const script = path.join(REPO_ROOT, scriptRel);
  const proc = spawnSync("python3", [script, ...args], {
    encoding: "utf8",
    cwd: REPO_ROOT,
  });
  return {
    ok: proc.status === 0,
    stdout: proc.stdout || "",
    stderr: proc.stderr || "",
  };
}

const server = new McpServer({
  name: "privacy-compliance-mcp",
  version: "0.1.0",
});

server.tool(
  "list_catalog",
  "List jurisdiction, framework, and platform catalog stubs (progressive disclosure tier 1).",
  {
    kind: z.enum(["jurisdiction", "framework", "platform", "all"]).optional().default("all"),
  },
  async ({ kind }) => {
    const catalog = readJson("registry/catalog.json") as {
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
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              disclaimer: catalog.disclaimer,
              baseline_frameworks: catalog.baseline_frameworks,
              optional_frameworks: catalog.optional_frameworks,
              suggest_module_url: catalog.contribution.suggest_module_url,
              entries: stubs,
            },
            null,
            2,
          ),
        },
      ],
    };
  },
);

server.tool(
  "retrieve_module",
  "Retrieve a full jurisdiction or framework module JSON by id.",
  {
    id: z.string(),
  },
  async ({ id }) => {
    const catalog = readJson("registry/catalog.json") as {
      entries: Array<{ id: string; module_path: string; kind: string }>;
    };
    const entry = catalog.entries.find((e) => e.id === id);
    if (!entry || entry.kind === "platform") {
      return {
        content: [{ type: "text", text: JSON.stringify({ error: "module_not_found", id }) }],
        isError: true,
      };
    }
    const mod = readJson(entry.module_path);
    return { content: [{ type: "text", text: JSON.stringify(mod, null, 2) }] };
  },
);

server.tool(
  "retrieve_platform_checks",
  "Retrieve platform access profile and checks by platform id.",
  {
    id: z.string(),
  },
  async ({ id }) => {
    const rel = path.join("registry", "platforms", `${id}.json`);
    const full = path.join(REPO_ROOT, rel);
    if (!fs.existsSync(full)) {
      return {
        content: [{ type: "text", text: JSON.stringify({ error: "platform_not_found", id }) }],
        isError: true,
      };
    }
    const mod = readJson(rel);
    return { content: [{ type: "text", text: JSON.stringify(mod, null, 2) }] };
  },
);

server.tool(
  "scan_repository_privacy_signals",
  "Read-only privacy signal scan. Returns identifiers only — never snippets or secret values.",
  {
    root: z.string(),
    output: z.string().optional(),
  },
  async ({ root, output }) => {
    const out =
      output ||
      path.join(root, "privacy-audit", "_mcp_scan", `privacy-inventory-${Date.now()}.json`);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    const result = runPython("skills/global-privacy-compliance-auditor/scripts/privacy_inventory.py", [
      "--root",
      root,
      "--output",
      out,
    ]);
    if (!result.ok) {
      return {
        content: [{ type: "text", text: JSON.stringify({ error: "scan_failed", stderr: result.stderr }) }],
        isError: true,
      };
    }
    const payload = fs.readFileSync(out, "utf8");
    return { content: [{ type: "text", text: payload }] };
  },
);

server.tool(
  "write_audit_artifact",
  "Create or finalize audit artifacts under the audited repo (privacy-audit/<run_id>/). Landing compliance-report.* at run root; frameworks/ for detail. No secrets.",
  {
    action: z.enum(["init", "finalize", "demo"]),
    mode: z.enum(["jurisdiction", "global_standards", "combined"]).optional(),
    modules: z.string().optional(),
    frameworks: z.string().optional(),
    framework_report_mode: z.enum(["touched", "full"]).optional(),
    run_dir: z.string().optional(),
    target: z.string().optional(),
    out: z.string().optional(),
  },
  async ({ action, mode, modules, frameworks, framework_report_mode, run_dir, target, out }) => {
    const args: string[] = [action];
    if (action === "init" || action === "demo") {
      if (action === "init") {
        args.push("--mode", mode || "global_standards");
        if (modules) args.push("--modules", modules);
        if (frameworks) args.push("--frameworks", frameworks);
        if (framework_report_mode) args.push("--framework-report-mode", framework_report_mode);
      }
      if (out) args.push("--out", out);
      else if (target) args.push("--target", target);
    }
    if (action === "finalize") {
      if (!run_dir) {
        return {
          content: [{ type: "text", text: JSON.stringify({ error: "run_dir_required" }) }],
          isError: true,
        };
      }
      args.push("--run-dir", run_dir);
    }
    const result = runPython("scripts/write_audit_artifact.py", args);
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: result.ok, stdout: result.stdout.trim(), stderr: result.stderr.trim() }),
        },
      ],
      isError: !result.ok,
    };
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
