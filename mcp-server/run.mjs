#!/usr/bin/env node
/**
 * Portable launcher for privacy-compliance MCP (all agent installs).
 *
 * Resolves ENGINE_ROOT from PRIVACY_ENGINE_ROOT / CURSOR_PLUGIN_ROOT /
 * CLAUDE_PLUGIN_ROOT / PLUGIN_ROOT, or parent of this mcp-server/ folder.
 * Builds dist/ on first run if missing (requires network once), then starts
 * the stdio server with PRIVACY_ENGINE_ROOT set.
 */
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_ROOT = __dirname;
const DIST = path.join(MCP_ROOT, "dist", "index.js");
const MARKER = path.join("registry", "catalog.json");

function looksLikeEngine(root) {
  return fs.existsSync(path.join(root, MARKER));
}

function resolveEngineRoot() {
  for (const key of [
    "PRIVACY_ENGINE_ROOT",
    "CURSOR_PLUGIN_ROOT",
    "CLAUDE_PLUGIN_ROOT",
    "PLUGIN_ROOT",
  ]) {
    const raw = (process.env[key] || "").trim();
    if (!raw) continue;
    const candidate = path.resolve(raw);
    if (looksLikeEngine(candidate)) return candidate;
  }
  const parent = path.resolve(MCP_ROOT, "..");
  if (looksLikeEngine(parent)) return parent;
  throw new Error(
    "Could not resolve ENGINE_ROOT for privacy-compliance MCP. Set PRIVACY_ENGINE_ROOT to a tree with registry/catalog.json.",
  );
}

function ensureBuilt() {
  if (fs.existsSync(DIST)) return;
  if (!fs.existsSync(path.join(MCP_ROOT, "package.json"))) {
    throw new Error(`MCP package.json missing under ${MCP_ROOT}`);
  }
  process.stderr.write(
    "[privacy-compliance-mcp] dist/ missing — running npm ci && npm run build once…\n",
  );
  const ci = spawnSync("npm", ["ci"], {
    cwd: MCP_ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (ci.status !== 0) {
    throw new Error(`npm ci failed:\n${ci.stderr || ci.stdout}`);
  }
  const build = spawnSync("npm", ["run", "build"], {
    cwd: MCP_ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (build.status !== 0 || !fs.existsSync(DIST)) {
    throw new Error(`npm run build failed:\n${build.stderr || build.stdout}`);
  }
}

const engineRoot = resolveEngineRoot();
process.env.PRIVACY_ENGINE_ROOT = engineRoot;
ensureBuilt();

const child = spawn(process.execPath, [DIST], {
  cwd: engineRoot,
  env: process.env,
  stdio: "inherit",
});

child.on("error", (err) => {
  console.error(err);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  if (signal) process.exit(1);
  process.exit(code ?? 1);
});
