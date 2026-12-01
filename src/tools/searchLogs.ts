import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ALLOWED_EXTENSIONS, DEFAULT_MAX_LINES, HARD_MAX_LINES } from "../config/guardrails.js";
import { resolveBaseLogsDir } from "../utils/pathGuard.js";
import { streamSearchLogFile, FileSearchResults, SearchAcrossResult } from "../utils/logParser.js";
import { formatToolError, handleToolError } from "../utils/errors.js";

export const SearchLogsInputSchema = z
  .object({
    query: z
      .string()
      .min(1)
      .max(500)
      .describe("Search string or token to locate across log files (e.g. error code, traceId, or exception class)"),
    severity: z
      .enum(["ERROR", "WARN", "ALL"])
      .optional()
      .default("ALL")
      .describe("Optional severity level filter: 'ERROR', 'WARN', or 'ALL' (default: 'ALL')"),
    maxMatches: z
      .number()
      .int()
      .min(1)
      .max(HARD_MAX_LINES)
      .optional()
      .default(DEFAULT_MAX_LINES)
      .describe(`Maximum total matches to return across all files (between 1 and ${HARD_MAX_LINES}, default: ${DEFAULT_MAX_LINES})`),
    redactSecrets: z
      .boolean()
      .optional()
      .default(true)
      .describe("Whether to mask API keys, tokens, database passwords, and emails")
  })
  .strict();

/**
 * Recursively discovers allowed log files inside the base logs directory up to a max depth.
 */
async function discoverLogFiles(
  realBaseDir: string,
  currentDir: string,
  currentDepth = 0,
  maxDepth = 3
): Promise<string[]> {
  if (currentDepth > maxDepth) return [];

  const discovered: string[] = [];
  let entries: fs.Dirent[];
  try {
    entries = await fs.promises.readdir(currentDir, { withFileTypes: true });
  } catch {
    return [];
  }

  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);

    if (entry.isDirectory()) {
      try {
        const realTarget = await fs.promises.realpath(fullPath);
        const rel = path.relative(realBaseDir, realTarget);
        if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
          const subFiles = await discoverLogFiles(realBaseDir, realTarget, currentDepth + 1, maxDepth);
          discovered.push(...subFiles);
        }
      } catch {
        // Skip inaccessible directory
      }
    } else if (entry.isFile() || entry.isSymbolicLink()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (ALLOWED_EXTENSIONS.includes(ext as (typeof ALLOWED_EXTENSIONS)[number])) {
        try {
          const realTarget = await fs.promises.realpath(fullPath);
          const rel = path.relative(realBaseDir, realTarget);
          if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
            const stat = await fs.promises.stat(realTarget);
            if (stat.isFile()) {
              discovered.push(realTarget);
            }
          }
        } catch {
          // Skip inaccessible file
        }
      }
    }
  }

  return discovered;
}

export function registerSearchLogsTool(server: McpServer, allowedLogsDir: string): void {
  server.tool(
    "search_across_logs",
    "Searches for a text pattern or trace ID across all accessible log files, returning bounded, redacted matches with line numbers.",
    SearchLogsInputSchema.shape,
    async (rawArgs) => {
      try {
        const parsed = SearchLogsInputSchema.safeParse(rawArgs);
        if (!parsed.success) {
          return formatToolError(
            "INVALID_INPUT",
            `Invalid input arguments: ${parsed.error.errors.map((e) => `${e.path.join(".")}: ${e.message}`).join(", ")}`,
            false,
            parsed.error.format()
          );
        }

        const startTime = Date.now();
        const realBaseDir = await resolveBaseLogsDir(allowedLogsDir);
        const logFiles = await discoverLogFiles(realBaseDir, realBaseDir);

        const maxTotalMatches = parsed.data.maxMatches;
        let remainingMatchesAllowed = maxTotalMatches;
        let totalMatchesFound = 0;
        let truncated = false;

        const results: FileSearchResults[] = [];

        for (const filePath of logFiles) {
          if (remainingMatchesAllowed <= 0) {
            truncated = true;
            break;
          }

          const relativePath = path.relative(realBaseDir, filePath).replace(/\\/g, "/");

          const searchResult = await streamSearchLogFile({
            filePath,
            relativePath,
            query: parsed.data.query,
            severity: parsed.data.severity,
            maxMatches: remainingMatchesAllowed,
            redactSecrets: parsed.data.redactSecrets
          });

          if (searchResult.matches.length > 0) {
            results.push({
              file: relativePath,
              matches: searchResult.matches
            });
            totalMatchesFound += searchResult.matches.length;
            remainingMatchesAllowed -= searchResult.matches.length;
          }

          if (searchResult.truncated) {
            truncated = true;
            break;
          }
        }

        const durationMs = Date.now() - startTime;
        const responseData: SearchAcrossResult = {
          metadata: {
            query: parsed.data.query,
            totalFilesScanned: logFiles.length,
            totalMatches: totalMatchesFound,
            truncated: truncated || remainingMatchesAllowed <= 0,
            durationMs
          },
          results
        };

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(responseData, null, 2)
            }
          ]
        };
      } catch (error) {
        return handleToolError(error);
      }
    }
  );
}
