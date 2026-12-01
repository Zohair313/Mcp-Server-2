import path from "node:path";

export const ALLOWED_EXTENSIONS = [".log", ".txt", ".jsonl"] as const;
export type AllowedExtension = (typeof ALLOWED_EXTENSIONS)[number];

export const MAX_FILE_READ_BYTES = 100 * 1024 * 1024; // 100 MB max file size limit
export const MAX_OUTPUT_BYTES = 16384; // 16 KB hard cap on response payload
export const DEFAULT_MAX_LINES = 50;
export const HARD_MAX_LINES = 200;
export const MAX_ERROR_GROUPS = 5000;

export const SERVER_NAME = "log-triage-mcp";
export const SERVER_VERSION = "1.0.3";
export const DEFAULT_LOGS_DIR = path.resolve(process.cwd(), "logs");
