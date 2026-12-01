import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export type ErrorCode =
  | "INVALID_INPUT"
  | "BLOCKED_PATH"
  | "UNSUPPORTED_FILE"
  | "FILE_NOT_FOUND"
  | "INTERNAL_ERROR";

export type ToolErrorResponse = CallToolResult;

export class LogTriageError extends Error {
  public readonly code: ErrorCode;
  public readonly retryable: boolean;
  public readonly details?: unknown;

  constructor(code: ErrorCode, message: string, retryable = false, details?: unknown) {
    super(message);
    this.name = "LogTriageError";
    this.code = code;
    this.retryable = retryable;
    this.details = details;
  }
}

export function formatToolError(
  code: ErrorCode,
  message: string,
  retryable = false,
  details?: unknown
): CallToolResult {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(
          {
            error: {
              code,
              message,
              retryable,
              ...(details !== undefined ? { details } : {})
            }
          },
          null,
          2
        )
      }
    ]
  };
}

export function handleToolError(error: unknown): CallToolResult {
  if (error instanceof LogTriageError) {
    return formatToolError(error.code, error.message, error.retryable, error.details);
  }
  const message = error instanceof Error ? error.message : String(error);
  return formatToolError("INTERNAL_ERROR", message, false);
}
