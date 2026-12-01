import fs from "node:fs";
import path from "node:path";
import { ALLOWED_EXTENSIONS, MAX_FILE_READ_BYTES } from "../config/guardrails.js";
import { LogTriageError } from "./errors.js";

function isInsideBaseDir(baseDir: string, targetPath: string): boolean {
  const relative = path.relative(baseDir, targetPath);
  return !relative.startsWith("..") && !path.isAbsolute(relative);
}

/**
 * Ensures the base logs directory exists and resolves its canonical realpath.
 */
export async function resolveBaseLogsDir(dirPath: string): Promise<string> {
  try {
    await fs.promises.mkdir(dirPath, { recursive: true });
    return await fs.promises.realpath(dirPath);
  } catch (error) {
    throw new LogTriageError(
      "INTERNAL_ERROR",
      `Failed to initialize logs directory '${dirPath}': ${error instanceof Error ? error.message : String(error)}`,
      false
    );
  }
}

export interface ValidatedFilePath {
  resolvedPath: string;
  relativePath: string;
  fileName: string;
  sizeBytes: number;
  modifiedAt: Date;
}

/**
 * Validates that a requested log file path is strictly within the allowed logs directory,
 * has an allowed extension, does not escape via directory traversal or symlinks, and exists.
 */
export async function validateLogPath(
  allowedLogsDir: string,
  userPath: string
): Promise<ValidatedFilePath> {
  if (!userPath || typeof userPath !== "string" || userPath.trim() === "") {
    throw new LogTriageError("INVALID_INPUT", "File path must be a non-empty string", false);
  }

  if (userPath.includes("\0")) {
    throw new LogTriageError("INVALID_INPUT", "File path contains invalid null byte character", false);
  }

  const realBaseDir = await resolveBaseLogsDir(allowedLogsDir);
  const candidatePath = path.resolve(realBaseDir, userPath);

  // 1. Lexical traversal check
  if (!isInsideBaseDir(realBaseDir, candidatePath)) {
    throw new LogTriageError(
      "BLOCKED_PATH",
      `Access denied: path '${userPath}' escapes the allowed logs directory`,
      false
    );
  }

  // 2. Extension check
  const ext = path.extname(candidatePath).toLowerCase();
  if (!ALLOWED_EXTENSIONS.includes(ext as (typeof ALLOWED_EXTENSIONS)[number])) {
    throw new LogTriageError(
      "UNSUPPORTED_FILE",
      `File extension '${ext}' is not supported. Allowed extensions: ${ALLOWED_EXTENSIONS.join(", ")}`,
      false
    );
  }

  // 3. Existence & Stat check
  let stat: fs.Stats;
  try {
    stat = await fs.promises.stat(candidatePath);
  } catch (err: unknown) {
    const nodeErr = err as NodeJS.ErrnoException;
    if (nodeErr.code === "ENOENT") {
      throw new LogTriageError("FILE_NOT_FOUND", `Log file not found: '${userPath}'`, false);
    }
    throw new LogTriageError(
      "INTERNAL_ERROR",
      `Unable to access file '${userPath}': ${nodeErr.message}`,
      false
    );
  }

  if (!stat.isFile()) {
    throw new LogTriageError("INVALID_INPUT", `Path '${userPath}' is not a regular file`, false);
  }

  if (stat.size > MAX_FILE_READ_BYTES) {
    throw new LogTriageError(
      "INVALID_INPUT",
      `File size (${stat.size} bytes) exceeds maximum allowed size of ${MAX_FILE_READ_BYTES} bytes`,
      false
    );
  }

  // 4. Realpath symlink escape check
  let realTargetPath: string;
  try {
    realTargetPath = await fs.promises.realpath(candidatePath);
  } catch (err) {
    throw new LogTriageError(
      "BLOCKED_PATH",
      `Failed to resolve real path for '${userPath}': ${err instanceof Error ? err.message : String(err)}`,
      false
    );
  }

  if (!isInsideBaseDir(realBaseDir, realTargetPath)) {
    throw new LogTriageError(
      "BLOCKED_PATH",
      `Access denied: symlink for '${userPath}' resolves outside allowed logs directory`,
      false
    );
  }

  const relativePath = path.relative(realBaseDir, realTargetPath).replace(/\\/g, "/");

  return {
    resolvedPath: realTargetPath,
    relativePath,
    fileName: path.basename(realTargetPath),
    sizeBytes: stat.size,
    modifiedAt: stat.mtime
  };
}

export interface ValidatedSubdir {
  resolvedDir: string;
  relativeDir: string;
}

/**
 * Validates that an optional subdirectory is strictly within the allowed logs directory.
 */
export async function validateSubdirPath(
  allowedLogsDir: string,
  subdir?: string
): Promise<ValidatedSubdir> {
  const realBaseDir = await resolveBaseLogsDir(allowedLogsDir);

  if (!subdir || subdir.trim() === "" || subdir === ".") {
    return { resolvedDir: realBaseDir, relativeDir: "" };
  }

  if (subdir.includes("\0")) {
    throw new LogTriageError("INVALID_INPUT", "Subdirectory path contains null byte character", false);
  }

  const candidateDir = path.resolve(realBaseDir, subdir);

  if (!isInsideBaseDir(realBaseDir, candidateDir)) {
    throw new LogTriageError(
      "BLOCKED_PATH",
      `Access denied: subdirectory '${subdir}' escapes the allowed logs directory`,
      false
    );
  }

  let stat: fs.Stats;
  try {
    stat = await fs.promises.stat(candidateDir);
  } catch (err: unknown) {
    const nodeErr = err as NodeJS.ErrnoException;
    if (nodeErr.code === "ENOENT") {
      throw new LogTriageError("FILE_NOT_FOUND", `Subdirectory not found: '${subdir}'`, false);
    }
    throw new LogTriageError(
      "INTERNAL_ERROR",
      `Unable to access directory '${subdir}': ${nodeErr.message}`,
      false
    );
  }

  if (!stat.isDirectory()) {
    throw new LogTriageError("INVALID_INPUT", `Path '${subdir}' is not a directory`, false);
  }

  const realSubdir = await fs.promises.realpath(candidateDir);
  if (!isInsideBaseDir(realBaseDir, realSubdir)) {
    throw new LogTriageError(
      "BLOCKED_PATH",
      `Access denied: subdirectory symlink resolves outside allowed logs directory`,
      false
    );
  }

  const relativeDir = path.relative(realBaseDir, realSubdir).replace(/\\/g, "/");
  return { resolvedDir: realSubdir, relativeDir };
}
