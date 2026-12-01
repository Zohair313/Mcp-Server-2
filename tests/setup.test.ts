import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import {
  parseSetupArgs,
  applySetupToTarget,
  getKnownClientTargets,
  type ClientTarget
} from "../src/cli/setup.js";

describe("MCP Client Auto-Setup CLI", () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mcp-setup-test-"));
  });

  afterEach(async () => {
    await fs.promises.rm(tempDir, { recursive: true, force: true });
  });

  it("parses setup CLI flags correctly", () => {
    const opts = parseSetupArgs([
      "node",
      "index.js",
      "setup",
      "--logs-dir",
      "./my-logs",
      "--dry-run",
      "--client",
      "cursor"
    ]);
    expect(opts.logsDir).toBe(path.resolve(process.cwd(), "./my-logs"));
    expect(opts.dryRun).toBe(true);
    expect(opts.uninstall).toBe(false);
    expect(opts.clientFilter).toBe("cursor");
  });

  it("returns known client targets with proper root keys", () => {
    const targets = getKnownClientTargets(tempDir, tempDir);
    const ids = targets.map((t) => t.id);
    expect(ids).toContain("antigravity");
    expect(ids).toContain("claude-desktop");
    expect(ids).toContain("cursor");
    expect(ids).toContain("vscode");

    const vscode = targets.find((t) => t.id === "vscode")!;
    expect(vscode.rootKey).toBe("servers");
    expect(vscode.includeTypeStdio).toBe(true);
  });

  it("merges log-triage into existing mcpServers without removing other servers", async () => {
    const configDir = path.join(tempDir, ".gemini", "config");
    await fs.promises.mkdir(configDir, { recursive: true });
    const configPath = path.join(configDir, "mcp_config.json");

    await fs.promises.writeFile(
      configPath,
      JSON.stringify({ mcpServers: { Neon: { serverUrl: "https://mcp.neon.tech/mcp" } } }, null, 2),
      "utf8"
    );

    const target: ClientTarget = {
      id: "antigravity",
      label: "Antigravity",
      configPath,
      rootKey: "mcpServers"
    };

    const res = await applySetupToTarget(target, {
      logsDir: "E:/app/logs",
      dryRun: false,
      uninstall: false
    });

    expect(res.status).toBe("updated");
    const updated = JSON.parse(await fs.promises.readFile(configPath, "utf8"));
    expect(updated.mcpServers.Neon).toEqual({ serverUrl: "https://mcp.neon.tech/mcp" });
    expect(updated.mcpServers["log-triage"]).toEqual({
      command: "npx",
      args: ["-y", "@zohairhussain/log-triage-mcp@latest", "--logs-dir", "E:/app/logs"]
    });
  });

  it("uses servers key with type: stdio for VS Code", async () => {
    const vscodeDir = path.join(tempDir, "Code", "User");
    await fs.promises.mkdir(vscodeDir, { recursive: true });
    const configPath = path.join(vscodeDir, "mcp.json");

    const target: ClientTarget = {
      id: "vscode",
      label: "VS Code",
      configPath,
      rootKey: "servers",
      includeTypeStdio: true
    };

    const res = await applySetupToTarget(target, {
      logsDir: "E:/app/logs",
      dryRun: false,
      uninstall: false
    });

    expect(res.status).toBe("updated");
    const updated = JSON.parse(await fs.promises.readFile(configPath, "utf8"));
    expect(updated.servers["log-triage"].type).toBe("stdio");
    expect(updated.servers["log-triage"].command).toBe("npx");
  });

  it("skips clients whose directory does not exist unless explicitly targeted", async () => {
    const target: ClientTarget = {
      id: "cursor",
      label: "Cursor",
      configPath: path.join(tempDir, ".cursor", "mcp.json"),
      rootKey: "mcpServers"
    };

    const skipped = await applySetupToTarget(target, {
      logsDir: "E:/app/logs",
      dryRun: false,
      uninstall: false
    });
    expect(skipped.status).toBe("skipped_not_installed");

    const forced = await applySetupToTarget(target, {
      logsDir: "E:/app/logs",
      dryRun: false,
      uninstall: false,
      clientFilter: "cursor"
    });
    expect(forced.status).toBe("updated");
    expect(fs.existsSync(target.configPath)).toBe(true);
  });

  it("cleanly removes log-triage with --uninstall", async () => {
    const configDir = path.join(tempDir, ".cursor");
    await fs.promises.mkdir(configDir, { recursive: true });
    const configPath = path.join(configDir, "mcp.json");

    await fs.promises.writeFile(
      configPath,
      JSON.stringify({
        mcpServers: {
          other: { command: "node" },
          "log-triage": { command: "npx", args: [] }
        }
      }),
      "utf8"
    );

    const target: ClientTarget = {
      id: "cursor",
      label: "Cursor",
      configPath,
      rootKey: "mcpServers"
    };

    const res = await applySetupToTarget(target, {
      logsDir: "E:/app/logs",
      dryRun: false,
      uninstall: true
    });

    expect(res.status).toBe("removed");
    const updated = JSON.parse(await fs.promises.readFile(configPath, "utf8"));
    expect(updated.mcpServers.other).toEqual({ command: "node" });
    expect(updated.mcpServers["log-triage"]).toBeUndefined();
  });

  it("refuses to overwrite corrupted JSON config files", async () => {
    const configDir = path.join(tempDir, ".cursor");
    await fs.promises.mkdir(configDir, { recursive: true });
    const configPath = path.join(configDir, "mcp.json");
    await fs.promises.writeFile(configPath, "{ invalid json", "utf8");

    const target: ClientTarget = {
      id: "cursor",
      label: "Cursor",
      configPath,
      rootKey: "mcpServers"
    };

    const res = await applySetupToTarget(target, {
      logsDir: "E:/app/logs",
      dryRun: false,
      uninstall: false
    });

    expect(res.status).toBe("error");
    expect(res.message).toContain("Failed to parse existing JSON");
  });
});
