#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { SERVER_NAME, SERVER_VERSION, DEFAULT_LOGS_DIR } from "./config/guardrails.js";
import { resolveBaseLogsDir } from "./utils/pathGuard.js";
import { registerListLogsTool } from "./tools/listLogs.js";
import { registerTriageLogTool } from "./tools/triageLog.js";
import { registerSearchLogsTool } from "./tools/searchLogs.js";
import { registerTriageGuideResource } from "./resources/triageGuide.js";
import { runSetupCli } from "./cli/setup.js";

/**
 * Parses CLI arguments for --logs-dir / -d flag.
 */
export function parseLogsDir(argv: string[]): string {
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--logs-dir" || arg === "-d") {
      if (i + 1 < argv.length) {
        return path.resolve(process.cwd(), argv[i + 1]);
      }
    } else if (arg.startsWith("--logs-dir=")) {
      return path.resolve(process.cwd(), arg.slice("--logs-dir=".length));
    }
  }

  if (process.env.LOGS_DIR) {
    return path.resolve(process.cwd(), process.env.LOGS_DIR);
  }

  return DEFAULT_LOGS_DIR;
}

/**
 * Creates and initializes the McpServer instance with all registered tools and resources.
 */
export async function createServer(targetLogsDir?: string): Promise<{ server: McpServer; resolvedLogsDir: string }> {
  const logsDir = targetLogsDir ?? parseLogsDir(process.argv);
  const resolvedLogsDir = await resolveBaseLogsDir(logsDir);

  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION
  });

  registerListLogsTool(server, resolvedLogsDir);
  registerTriageLogTool(server, resolvedLogsDir);
  registerSearchLogsTool(server, resolvedLogsDir);
  registerTriageGuideResource(server);

  return { server, resolvedLogsDir };
}

/**
 * CLI execution entrypoint.
 */
async function main() {
  if (process.argv[2] === "setup") {
    try {
      await runSetupCli(process.argv);
      process.exit(0);
    } catch (error) {
      console.error(`[${SERVER_NAME}] Setup error:`, error);
      process.exit(1);
    }
  }

  try {
    const { server, resolvedLogsDir } = await createServer();

    // Critical startup diagnostics sent ONLY to stderr to keep stdout 100% clean for JSON-RPC
    console.error(`[${SERVER_NAME}] Initialized MCP server v${SERVER_VERSION}`);
    console.error(`[${SERVER_NAME}] Watching logs directory: ${resolvedLogsDir}`);

    const transport = new StdioServerTransport();
    await server.connect(transport);

    console.error(`[${SERVER_NAME}] Connected to StdioServerTransport. Ready for JSON-RPC messages.`);

    const shutdown = async () => {
      console.error(`[${SERVER_NAME}] Shutting down...`);
      try {
        await server.close();
      } catch (err) {
        console.error(`[${SERVER_NAME}] Error during close:`, err);
      }
      process.exit(0);
    };

    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  } catch (error) {
    console.error(`[${SERVER_NAME}] Fatal startup error:`, error);
    process.exit(1);
  }
}

// Execute main only when run directly as CLI
const isDirectCliExecution =
  Boolean(process.argv[1]) &&
  (path.resolve(process.argv[1]) === fileURLToPath(import.meta.url) ||
    process.argv[1].replace(/\\/g, "/").endsWith("dist/index.js") ||
    process.argv[1].replace(/\\/g, "/").endsWith("src/index.ts") ||
    process.argv[1].includes("log-triage-mcp"));

if (isDirectCliExecution) {
  main();
}
