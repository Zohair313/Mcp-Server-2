import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ALLOWED_EXTENSIONS } from "../config/guardrails.js";
import { validateSubdirPath, resolveBaseLogsDir } from "../utils/pathGuard.js";
import { formatToolError, handleToolError } from "../utils/errors.js";

export const ListLogsInputSchema = z
  .object({
    subdir: z
      .string()
      .optional()
      .describe("Optional relative subdirectory within the logs directory to list files from")
  })
  .strict();

export interface LogFileInfo {
  relativePath: string;
  fileName: string;
  sizeBytes: number;
  modifiedAt: string;
}

export function registerListLogsTool(server: McpServer, allowedLogsDir: string): void {
  server.tool(
    "list_log_files",
    "Lists accessible log files (.log, .txt, .jsonl) inside the allowed logs directory with their sizes and modification times.",
    ListLogsInputSchema.shape,
    async (rawArgs) => {
      try {
        const parsed = ListLogsInputSchema.safeParse(rawArgs);
        if (!parsed.success) {
          return formatToolError(
            "INVALID_INPUT",
            `Invalid input arguments: ${parsed.error.issues.map((e) => `${e.path.join(".")}: ${e.message}`).join(", ")}`,
            false,
            parsed.error.format()
          );
        }

        const realBaseDir = await resolveBaseLogsDir(allowedLogsDir);
        const { resolvedDir, relativeDir } = await validateSubdirPath(realBaseDir, parsed.data.subdir);

        const dirEntries = await fs.promises.readdir(resolvedDir, { withFileTypes: true });
        const files: LogFileInfo[] = [];

        for (const entry of dirEntries) {
          if (!entry.isFile() && !entry.isSymbolicLink()) {
            continue;
          }

          const ext = path.extname(entry.name).toLowerCase();
          if (!ALLOWED_EXTENSIONS.includes(ext as (typeof ALLOWED_EXTENSIONS)[number])) {
            continue;
          }

          const fullFilePath = path.join(resolvedDir, entry.name);

          try {
            // Check realpath for symlinks to ensure they don't point outside
            const realTarget = await fs.promises.realpath(fullFilePath);
            const relFromBase = path.relative(realBaseDir, realTarget);
            if (relFromBase.startsWith("..") || path.isAbsolute(relFromBase)) {
              continue; // Skip symlinks pointing outside
            }

            const stat = await fs.promises.stat(realTarget);
            if (!stat.isFile()) {
              continue;
            }

            const relPath = relativeDir ? `${relativeDir}/${entry.name}` : entry.name;
            files.push({
              relativePath: relPath.replace(/\\/g, "/"),
              fileName: entry.name,
              sizeBytes: stat.size,
              modifiedAt: stat.mtime.toISOString()
            });
          } catch {
            // Broken symlink or inaccessible file, skip gracefully
            continue;
          }
        }

        // Sort files by modifiedAt descending (most recent first)
        files.sort((a, b) => new Date(b.modifiedAt).getTime() - new Date(a.modifiedAt).getTime());

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  logsDir: relativeDir || ".",
                  totalFiles: files.length,
                  files
                },
                null,
                2
              )
            }
          ]
        };
      } catch (error) {
        return handleToolError(error);
      }
    }
  );
}
