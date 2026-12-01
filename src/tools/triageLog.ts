import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { DEFAULT_MAX_LINES, HARD_MAX_LINES } from "../config/guardrails.js";
import { validateLogPath } from "../utils/pathGuard.js";
import { streamTriageLogFile } from "../utils/logParser.js";
import { formatToolError, handleToolError } from "../utils/errors.js";

export const TriageLogInputSchema = z
  .object({
    filePath: z
      .string()
      .min(1)
      .describe("Relative path to the log file within the allowed logs directory (e.g. 'app.log' or 'services/api.log')"),
    severity: z
      .enum(["ERROR", "WARN", "ALL"])
      .optional()
      .default("ERROR")
      .describe("Severity level filter: 'ERROR' (errors and fatal), 'WARN' (warnings and errors), or 'ALL' (all lines)"),
    groupDuplicates: z
      .boolean()
      .optional()
      .default(true)
      .describe("Whether to collapse duplicate/repeated error messages into grouped entries with frequency counts"),
    maxLines: z
      .number()
      .int()
      .min(1)
      .max(HARD_MAX_LINES)
      .optional()
      .default(DEFAULT_MAX_LINES)
      .describe(`Maximum entries/lines to return (between 1 and ${HARD_MAX_LINES}, default: ${DEFAULT_MAX_LINES})`),
    redactSecrets: z
      .boolean()
      .optional()
      .default(true)
      .describe("Whether to mask API keys, bearer tokens, database connection passwords, and emails")
  })
  .strict();

export function registerTriageLogTool(server: McpServer, allowedLogsDir: string): void {
  server.tool(
    "triage_log_file",
    "Analyzes a log file, collapses duplicate errors, extracts root cause signatures, redacts sensitive credentials, and provides a bounded summary.",
    TriageLogInputSchema.shape,
    async (rawArgs) => {
      try {
        const parsed = TriageLogInputSchema.safeParse(rawArgs);
        if (!parsed.success) {
          return formatToolError(
            "INVALID_INPUT",
            `Invalid input arguments: ${parsed.error.errors.map((e) => `${e.path.join(".")}: ${e.message}`).join(", ")}`,
            false,
            parsed.error.format()
          );
        }

        const validatedFile = await validateLogPath(allowedLogsDir, parsed.data.filePath);

        const result = await streamTriageLogFile({
          filePath: validatedFile.resolvedPath,
          relativePath: validatedFile.relativePath,
          severity: parsed.data.severity,
          groupDuplicates: parsed.data.groupDuplicates,
          maxLines: parsed.data.maxLines,
          redactSecrets: parsed.data.redactSecrets
        });

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(result, null, 2)
            }
          ]
        };
      } catch (error) {
        return handleToolError(error);
      }
    }
  );
}
