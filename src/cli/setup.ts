import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SERVER_NAME, SERVER_VERSION } from "../config/guardrails.js";

export interface ClientTarget {
  id: string;
  label: string;
  configPath: string;
  rootKey: "mcpServers" | "servers";
  includeTypeStdio?: boolean;
}

export interface SetupOptions {
  logsDir: string;
  dryRun: boolean;
  uninstall: boolean;
  clientFilter?: string;
}

export interface SetupResult {
  client: string;
  configPath: string;
  status: "updated" | "removed" | "skipped_not_installed" | "would_update" | "would_remove" | "error";
  message?: string;
}

/**
 * Returns standard MCP configuration file locations for supported AI clients.
 */
export function getKnownClientTargets(homeDir = os.homedir(), appDataDir = process.env.APPDATA): ClientTarget[] {
  const platform = os.platform();
  const appData = appDataDir || path.join(homeDir, "AppData", "Roaming");

  const claudeDesktopPath =
    platform === "win32"
      ? path.join(appData, "Claude", "claude_desktop_config.json")
      : platform === "darwin"
        ? path.join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json")
        : path.join(homeDir, ".config", "Claude", "claude_desktop_config.json");

  const vsCodePath =
    platform === "win32"
      ? path.join(appData, "Code", "User", "mcp.json")
      : platform === "darwin"
        ? path.join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json")
        : path.join(homeDir, ".config", "Code", "User", "mcp.json");

  return [
    {
      id: "antigravity",
      label: "Antigravity / Gemini Config",
      configPath: path.join(homeDir, ".gemini", "config", "mcp_config.json"),
      rootKey: "mcpServers"
    },
    {
      id: "gemini-cli",
      label: "Gemini CLI",
      configPath: path.join(homeDir, ".gemini", "settings.json"),
      rootKey: "mcpServers"
    },
    {
      id: "claude-desktop",
      label: "Claude Desktop",
      configPath: claudeDesktopPath,
      rootKey: "mcpServers"
    },
    {
      id: "claude-code",
      label: "Claude Code",
      configPath: path.join(homeDir, ".claude.json"),
      rootKey: "mcpServers"
    },
    {
      id: "cursor",
      label: "Cursor",
      configPath: path.join(homeDir, ".cursor", "mcp.json"),
      rootKey: "mcpServers"
    },
    {
      id: "windsurf",
      label: "Windsurf",
      configPath: path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
      rootKey: "mcpServers"
    },
    {
      id: "vscode",
      label: "VS Code",
      configPath: vsCodePath,
      rootKey: "servers",
      includeTypeStdio: true
    }
  ];
}

/**
 * Parses CLI flags for the `setup` subcommand.
 */
export function parseSetupArgs(argv: string[]): SetupOptions {
  let logsDir = path.resolve(process.cwd(), "logs");
  let dryRun = false;
  let uninstall = false;
  let clientFilter: string | undefined;

  for (let i = 3; i < argv.length; i++) {
    const arg = argv[i];
    if ((arg === "--logs-dir" || arg === "-d") && i + 1 < argv.length) {
      logsDir = path.resolve(process.cwd(), argv[++i]);
    } else if (arg.startsWith("--logs-dir=")) {
      logsDir = path.resolve(process.cwd(), arg.slice("--logs-dir=".length));
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--uninstall" || arg === "--remove") {
      uninstall = true;
    } else if ((arg === "--client" || arg === "-c") && i + 1 < argv.length) {
      clientFilter = argv[++i].toLowerCase();
    } else if (arg.startsWith("--client=")) {
      clientFilter = arg.slice("--client=".length).toLowerCase();
    }
  }

  return { logsDir, dryRun, uninstall, clientFilter };
}

/**
 * Safely merges or removes the `log-triage` MCP server entry in a single client config file.
 */
export async function applySetupToTarget(target: ClientTarget, options: SetupOptions): Promise<SetupResult> {
  const parentDir = path.dirname(target.configPath);
  const fileExists = fs.existsSync(target.configPath);
  const parentExists = fs.existsSync(parentDir);

  // Only configure clients whose config directory or file exists (unless explicitly targeted by --client)
  const explicitlyTargeted = Boolean(options.clientFilter && options.clientFilter === target.id);
  if (!fileExists && !parentExists && !explicitlyTargeted) {
    return {
      client: target.label,
      configPath: target.configPath,
      status: "skipped_not_installed"
    };
  }

  let configObj: Record<string, unknown> = {};
  if (fileExists) {
    try {
      const raw = await fs.promises.readFile(target.configPath, "utf8");
      if (raw.trim().length > 0) {
        const parsed = JSON.parse(raw);
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          return {
            client: target.label,
            configPath: target.configPath,
            status: "error",
            message: "Config file root is not a JSON object"
          };
        }
        configObj = parsed as Record<string, unknown>;
      }
    } catch (err) {
      return {
        client: target.label,
        configPath: target.configPath,
        status: "error",
        message: `Failed to parse existing JSON: ${err instanceof Error ? err.message : String(err)}`
      };
    }
  }

  const existingSection =
    typeof configObj[target.rootKey] === "object" &&
    configObj[target.rootKey] !== null &&
    !Array.isArray(configObj[target.rootKey])
      ? ({ ...(configObj[target.rootKey] as Record<string, unknown>) })
      : {};

  if (options.uninstall) {
    if (!("log-triage" in existingSection)) {
      return {
        client: target.label,
        configPath: target.configPath,
        status: "skipped_not_installed",
        message: "log-triage entry not present"
      };
    }

    if (options.dryRun) {
      return {
        client: target.label,
        configPath: target.configPath,
        status: "would_remove"
      };
    }

    delete existingSection["log-triage"];
    configObj[target.rootKey] = existingSection;
    await fs.promises.writeFile(target.configPath, JSON.stringify(configObj, null, 2) + "\n", "utf8");
    return {
      client: target.label,
      configPath: target.configPath,
      status: "removed"
    };
  }

  const entry: Record<string, unknown> = {
    ...(target.includeTypeStdio ? { type: "stdio" } : {}),
    command: "npx",
    args: [
      "-y",
      "@zohairhussain/log-triage-mcp@latest",
      "--logs-dir",
      options.logsDir.replace(/\\/g, "/")
    ]
  };

  if (options.dryRun) {
    return {
      client: target.label,
      configPath: target.configPath,
      status: "would_update"
    };
  }

  await fs.promises.mkdir(parentDir, { recursive: true });
  existingSection["log-triage"] = entry;
  configObj[target.rootKey] = existingSection;

  await fs.promises.writeFile(target.configPath, JSON.stringify(configObj, null, 2) + "\n", "utf8");

  return {
    client: target.label,
    configPath: target.configPath,
    status: "updated"
  };
}

/**
 * Executes the `setup` subcommand across all detected or requested MCP clients.
 */
export async function runSetupCli(argv: string[]): Promise<void> {
  const options = parseSetupArgs(argv);
  const allTargets = getKnownClientTargets();

  const targets = options.clientFilter && options.clientFilter !== "all"
    ? allTargets.filter((t) => t.id === options.clientFilter)
    : allTargets;

  if (targets.length === 0) {
    console.error(`[${SERVER_NAME}] Unknown client '${options.clientFilter}'. Available: ${allTargets.map((t) => t.id).join(", ")}, all`);
    process.exit(1);
  }

  console.error(`[${SERVER_NAME}] v${SERVER_VERSION} — MCP Client Auto-Setup`);
  console.error(`Logs directory: ${options.logsDir}`);
  if (options.dryRun) {
    console.error("Mode: DRY RUN (no files will be modified)");
  }

  const results: SetupResult[] = [];
  for (const target of targets) {
    const res = await applySetupToTarget(target, options);
    results.push(res);

    if (res.status === "updated" || res.status === "removed" || res.status === "would_update" || res.status === "would_remove") {
      console.error(`  ✓ [${res.status}] ${res.client} -> ${res.configPath}`);
    } else if (res.status === "error") {
      console.error(`  ✗ [error] ${res.client} (${res.configPath}): ${res.message}`);
    }
  }

  const touched = results.filter((r) => r.status === "updated" || r.status === "removed" || r.status === "would_update" || r.status === "would_remove");
  if (touched.length === 0) {
    console.error("No installed MCP client configs found. Pass --client <id> (e.g. --client antigravity, --client cursor, --client claude-desktop) to create one.");
  } else {
    console.error(`\nDone! Restart your AI client(s) to activate 'log-triage'.`);
  }
}
