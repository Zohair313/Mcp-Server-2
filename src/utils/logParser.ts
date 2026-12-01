import fs from "node:fs";
import readline from "node:readline";
import { HARD_MAX_LINES, DEFAULT_MAX_LINES, MAX_OUTPUT_BYTES, MAX_ERROR_GROUPS } from "../config/guardrails.js";
import { redactSecrets } from "./redactor.js";

export type SeverityFilter = "ERROR" | "WARN" | "INFO" | "ALL";
export type DetectedSeverity = "ERROR" | "WARN" | "INFO" | "DEBUG";

export interface LogEntrySummary {
  lineNumber: number;
  timestamp?: string;
  severity: DetectedSeverity;
  message: string;
}

export interface ErrorGroup {
  signature: string;
  severity: DetectedSeverity;
  count: number;
  firstSeen: string;
  lastSeen: string;
  sample: string;
}

export interface TriageResult {
  metadata: {
    filePath: string;
    totalLinesScanned: number;
    matchedCount: number;
    uniqueGroups: number;
    returnedEntries: number;
    truncated: boolean;
    filterApplied: {
      severity: SeverityFilter;
      groupDuplicates: boolean;
      maxLines: number;
      redactSecrets: boolean;
    };
    durationMs: number;
  };
  errorGroups?: ErrorGroup[];
  recentEntries: LogEntrySummary[];
}

export interface SearchMatch {
  lineNumber: number;
  severity: DetectedSeverity;
  timestamp?: string;
  line: string;
}

export interface FileSearchResults {
  file: string;
  matches: SearchMatch[];
}

export interface SearchAcrossResult {
  metadata: {
    query: string;
    totalFilesScanned: number;
    totalMatches: number;
    truncated: boolean;
    durationMs: number;
  };
  results: FileSearchResults[];
}

/**
 * Extracts comprehensive error message, code, and top stack trace frames from JSON log objects.
 */
function extractJsonLogMessage(obj: Record<string, unknown>, fallbackLine: string): string {
  const parts: string[] = [];

  if (obj.msg && typeof obj.msg === "string") {
    parts.push(obj.msg);
  } else if (obj.message && typeof obj.message === "string") {
    parts.push(obj.message);
  }

  const errObj = (obj.err || obj.error) as Record<string, unknown> | string | undefined;
  if (errObj) {
    if (typeof errObj === "string") {
      if (!parts.includes(errObj)) parts.push(errObj);
    } else if (typeof errObj === "object") {
      const errType = String(errObj.type || errObj.name || "");
      const errMsg = String(errObj.message || "");
      const errCode = errObj.code || errObj.statusCode ? `(${String(errObj.code || errObj.statusCode)})` : "";
      const errStack = typeof errObj.stack === "string" ? errObj.stack : undefined;

      if (errStack) {
        // Extract top 3 frames of the stack trace preserving root cause file and line number
        const stackFrames = errStack
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean)
          .slice(0, 3);
        const stackSummary = stackFrames.join(" -> ");
        if (!parts.some((p) => p.includes(stackSummary))) {
          parts.push(stackSummary);
        }
      } else if (errMsg) {
        const fullErr = [errType, errCode, errMsg].filter(Boolean).join(" ");
        if (!parts.includes(fullErr)) {
          parts.push(fullErr);
        }
      }
    }
  }

  return parts.length > 0 ? parts.join(" | ") : fallbackLine;
}

/**
 * Normalizes log message to create a deterministic signature for grouping duplicate errors.
 */
export function generateSignature(text: string): string {
  if (!text) return "<EMPTY>";

  let clean = text;

  // If JSON, extract combined error context including stack frames
  if (clean.trimStart().startsWith("{") && clean.trimEnd().endsWith("}")) {
    try {
      const parsed = JSON.parse(clean);
      clean = extractJsonLogMessage(parsed, clean);
    } catch {
      // not valid JSON, proceed with raw text
    }
  }

  // 0. Redact secrets, tokens, and emails first so dynamic credentials don't fragment signatures
  clean = redactSecrets(clean);

  // 1. Replace ISO / date timestamps
  clean = clean.replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/gi, "<TIME>");
  // 2. Replace unix epoch millisecond timestamps
  clean = clean.replace(/\b1[5-7]\d{11,12}\b/g, "<EPOCH>");
  // 3. Replace UUIDs / GUIDs / Trace IDs (standard 8-4-4-4-12 or multi-segment hex)
  clean = clean.replace(/\b[0-9a-fA-F]{4,12}(?:-[0-9a-fA-F]{3,12}){2,}\b/g, "<UUID>");
  // 4. Replace IP:Port and IPs
  clean = clean.replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?\b/g, "<IP>");
  // 5. Replace hex memory addresses (0x...)
  clean = clean.replace(/\b0x[0-9a-fA-F]+\b/g, "<HEX>");
  // 6. Replace object hashes / commit shas (24-64 hex chars)
  clean = clean.replace(/\b[0-9a-fA-F]{24,64}\b/g, "<HASH>");
  // 7. Normalize file paths with line/column numbers
  clean = clean.replace(/(?:[a-zA-Z]:[\\/]|(?:\/[a-zA-Z0-9._-]+)+)[\\/][a-zA-Z0-9._-]+:\d+(?::\d+)?/g, "<FILE:LINE>");
  // 8. Replace standalone numbers (IDs, PIDs, ports, counters)
  clean = clean.replace(/\b\d+\b/g, "<NUM>");
  // 9. Normalize multiple whitespaces
  clean = clean.replace(/\s+/g, " ").trim();

  // Bounded signature length
  return clean.length > 180 ? `${clean.substring(0, 180)}...` : clean;
}

/**
 * Extracts timestamp, severity, and message from a raw log line.
 */
export function parseLogLine(rawLine: string): {
  timestamp?: string;
  severity: DetectedSeverity;
  message: string;
} {
  const line = rawLine.trim();
  if (!line) {
    return { severity: "DEBUG", message: "" };
  }

  // Check JSON format
  if (line.startsWith("{") && line.endsWith("}")) {
    try {
      const obj = JSON.parse(line);
      let severity: DetectedSeverity = "INFO";

      const lvl = obj.level ?? obj.severity ?? obj.lvl ?? obj.log_level;
    
      if (typeof lvl === "number") {
        if (lvl >= 50) severity = "ERROR";
        else if (lvl >= 40) severity = "WARN";
        else if (lvl >= 30) severity = "INFO";
        else severity = "DEBUG";
      } else if (typeof lvl === "string") {
        const upper = lvl.toUpperCase();
        if (["ERROR", "FATAL", "CRITICAL", "SEVERE", "ERR"].includes(upper)) severity = "ERROR";
        else if (["WARN", "WARNING"].includes(upper)) severity = "WARN";
        else if (["INFO", "NOTICE"].includes(upper)) severity = "INFO";
        else if (["DEBUG", "TRACE"].includes(upper)) severity = "DEBUG";
      }

      const timestamp = obj.time || obj.timestamp || obj["@timestamp"] || obj.ts;
      const message = extractJsonLogMessage(obj, line);

      return {
        timestamp: timestamp ? String(timestamp) : undefined,
        severity,
        message: String(message)
      };
    } catch {
      // Fall through to plain text parsing
    }
  }

  // Plain text format: check severity regex (including Pino/JSON level patterns in cut text)
  let detectedSeverity: DetectedSeverity = "INFO";

  // Check Google glog / klog prefix format (e.g. E1127 10:30:40, W1127, I1127, F1127)
  const glogMatch = line.match(/^([IWEF])\d{4}\s+(\d{2}:\d{2}:\d{2}(?:\.\d+)?)/);
  if (glogMatch) {
    const levelChar = glogMatch[1];
    if (levelChar === "E" || levelChar === "F") detectedSeverity = "ERROR";
    else if (levelChar === "W") detectedSeverity = "WARN";
    else if (levelChar === "I") {
      // Check if attached continuation lines contain an explicit failure/unavailable status
      if (
        /\b(?:ERROR|FATAL|EXCEPTION|PANIC)\b/i.test(line) ||
        /"status"\s*:\s*"UNAVAILABLE"/i.test(line) ||
        /"code"\s*:\s*5\d{2}/i.test(line)
      ) {
        detectedSeverity = "ERROR";
      } else {
        detectedSeverity = "INFO";
      }
    }
  } else if (
    /\b(?:ERROR|FATAL|CRITICAL|SEVERE|ERR|EXCEPTION|PANIC)\b/i.test(line) ||
    /"level"\s*:\s*(?:5\d|6\d|"error")/i.test(line) ||
    /"status"\s*:\s*"UNAVAILABLE"/i.test(line) ||
    /"code"\s*:\s*5\d{2}/i.test(line)
  ) {
    detectedSeverity = "ERROR";
  } else if (
    /\b(?:WARN|WARNING)\b/i.test(line) ||
    /"level"\s*:\s*(?:4\d|"warn")/i.test(line)
  ) {
    detectedSeverity = "WARN";
  } else if (
    /\b(?:INFO|NOTICE)\b/i.test(line) ||
    /"level"\s*:\s*(?:3\d|"info")/i.test(line)
  ) {
    detectedSeverity = "INFO";
  } else if (
    /\b(?:DEBUG|TRACE)\b/i.test(line) ||
    /"level"\s*:\s*(?:[12]\d|"debug")/i.test(line)
  ) {
    detectedSeverity = "DEBUG";
  }

  // Try extracting timestamp
  const dateMatch = line.match(/^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?/);
  const timestamp = dateMatch ? dateMatch[1] : glogMatch ? glogMatch[2] : undefined;

  return {
    timestamp,
    severity: detectedSeverity,
    message: line
  };
}

/**
 * Checks if a detected severity satisfies the requested filter.
 */
export function matchesSeverity(detected: DetectedSeverity, filter: SeverityFilter): boolean {
  if (filter === "ALL") return true;
  if (filter === "ERROR") return detected === "ERROR";
  if (filter === "WARN") return detected === "ERROR" || detected === "WARN";
  if (filter === "INFO") return detected === "ERROR" || detected === "WARN" || detected === "INFO";
  return true;
}

export interface LogicalEntry {
  lineNumber: number;
  rawLine: string;
}

/**
 * Checks if a physical log line is a continuation line of a multi-line entry (e.g. stack trace frame or JSON block).
 */
export function isContinuationLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;

  // Complete single-line JSON object is NEVER a continuation line
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    return false;
  }

  // Explicit stack traces, causes, Go panics, or formatted JSON continuation fragments
  if (
    /^(?:at\s+|Caused\s+by:|goroutine\s+\d+|runtime\.|\}|"error":)/i.test(trimmed) ||
    trimmed === "{"
  ) {
    return true;
  }

  // Indented lines (whitespace/tab) that do not start a new log entry header
  if (line.startsWith(" ") || line.startsWith("\t")) {
    const isNewHeader =
      /^\[?\d{4}-\d{2}-\d{2}/.test(trimmed) ||
      /^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}/.test(trimmed);
    return !isNewHeader;
  }

  return false;
}

/**
 * Async generator that reads from readline and yields complete logical entries,
 * buffering and attaching indented multi-line stack frames to their parent header.
 */
export async function* streamLogicalEntries(
  rl: readline.Interface,
  onPhysicalLine?: () => void
): AsyncGenerator<LogicalEntry> {
  let current: { lineNumber: number; lines: string[] } | null = null;
  let physicalCount = 0;

  for await (const line of rl) {
    physicalCount++;
    if (onPhysicalLine) onPhysicalLine();

    if (isContinuationLine(line) && current) {
      if (current.lines.length < 10) {
        current.lines.push(line.trim());
      }
      continue;
    }

    if (current) {
      yield {
        lineNumber: current.lineNumber,
        rawLine: current.lines.join(" -> ")
      };
      current = null;
    }

    current = {
      lineNumber: physicalCount,
      lines: [line]
    };
  }

  if (current) {
    yield {
      lineNumber: current.lineNumber,
      rawLine: current.lines.join(" -> ")
    };
  }
}

export interface StreamTriageOptions {
  filePath: string;
  relativePath: string;
  severity?: SeverityFilter;
  groupDuplicates?: boolean;
  maxLines?: number;
  redactSecrets?: boolean;
  query?: string;
}

/**
 * Streams a log file line-by-line with bounded memory, grouping duplicates,
 * filtering by severity/query, redacting secrets, and respecting byte/line limits.
 */
export async function streamTriageLogFile(options: StreamTriageOptions): Promise<TriageResult> {
  const startTime = Date.now();
  const severityFilter = options.severity ?? "ERROR";
  const groupDuplicates = options.groupDuplicates ?? true;
  const redact = options.redactSecrets ?? true;
  const maxLines = Math.min(Math.max(1, options.maxLines ?? DEFAULT_MAX_LINES), HARD_MAX_LINES);

  const fileStream = fs.createReadStream(options.filePath, { encoding: "utf8" });
  const rl = readline.createInterface({
    input: fileStream,
    crlfDelay: Infinity
  });

  let totalLinesScanned = 0;
  let matchedCount = 0;
  let truncated = false;
  let estimatedOutputBytes = 0;

  const groupsMap = new Map<string, ErrorGroup>();
  const recentEntries: LogEntrySummary[] = [];

  const lowerQuery = options.query?.toLowerCase();

  try {
    for await (const entry of streamLogicalEntries(rl, () => totalLinesScanned++)) {
      const rawLine = entry.rawLine;
      const parsed = parseLogLine(rawLine);

      if (!matchesSeverity(parsed.severity, severityFilter)) {
        continue;
      }

      if (lowerQuery && !rawLine.toLowerCase().includes(lowerQuery)) {
        continue;
      }

      matchedCount++;

      const finalMessage = redact ? redactSecrets(parsed.message) : parsed.message;
      const displayTimestamp = parsed.timestamp || `line ${entry.lineNumber}`;

      if (groupDuplicates) {
        const sig = generateSignature(rawLine);
        const existing = groupsMap.get(sig);
        if (existing) {
          existing.count++;
          existing.lastSeen = displayTimestamp;
        } else if (groupsMap.size < MAX_ERROR_GROUPS) {
          groupsMap.set(sig, {
            signature: sig,
            severity: parsed.severity,
            count: 1,
            firstSeen: displayTimestamp,
            lastSeen: displayTimestamp,
            sample: finalMessage.length > 500 ? `${finalMessage.substring(0, 500)}...` : finalMessage
          });
        } else {
          truncated = true;
        }
      }

      // Collect recent entries up to maxLines
      if (recentEntries.length < maxLines) {
        const logEntry: LogEntrySummary = {
          lineNumber: entry.lineNumber,
          timestamp: parsed.timestamp,
          severity: parsed.severity,
          message: finalMessage.length > 500 ? `${finalMessage.substring(0, 500)}...` : finalMessage
        };
        recentEntries.push(logEntry);
        estimatedOutputBytes += JSON.stringify(logEntry).length;
      } else {
        truncated = true;
      }

      // Check output byte budget
      if (estimatedOutputBytes >= MAX_OUTPUT_BYTES) {
        truncated = true;
        break;
      }
    }
  } finally {
    rl.close();
    fileStream.destroy();
  }

  // Convert groups map to sorted array (highest count first)
  let sortedGroups: ErrorGroup[] | undefined;
  if (groupDuplicates) {
    if (groupsMap.size > maxLines) {
      truncated = true;
    }
    sortedGroups = Array.from(groupsMap.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, maxLines);
  }

  const durationMs = Date.now() - startTime;

  return {
    metadata: {
      filePath: options.relativePath,
      totalLinesScanned,
      matchedCount,
      uniqueGroups: groupsMap.size,
      returnedEntries: recentEntries.length,
      truncated,
      filterApplied: {
        severity: severityFilter,
        groupDuplicates,
        maxLines,
        redactSecrets: redact
      },
      durationMs
    },
    ...(sortedGroups ? { errorGroups: sortedGroups } : {}),
    recentEntries
  };
}

export interface StreamSearchOptions {
  filePath: string;
  relativePath: string;
  query: string;
  severity?: SeverityFilter;
  maxMatches?: number;
  redactSecrets?: boolean;
}

/**
 * Searches a single log file for query string, returning bounded matches.
 */
export async function streamSearchLogFile(options: StreamSearchOptions): Promise<{
  matches: SearchMatch[];
  matchedCount: number;
  scannedCount: number;
  truncated: boolean;
}> {
  const maxMatches = Math.min(Math.max(1, options.maxMatches ?? DEFAULT_MAX_LINES), HARD_MAX_LINES);
  const severityFilter = options.severity ?? "ALL";
  const redact = options.redactSecrets ?? true;
  const lowerQuery = options.query.toLowerCase();

  const fileStream = fs.createReadStream(options.filePath, { encoding: "utf8" });
  const rl = readline.createInterface({
    input: fileStream,
    crlfDelay: Infinity
  });

  const matches: SearchMatch[] = [];
  let scannedCount = 0;
  let matchedCount = 0;
  let truncated = false;

  try {
    for await (const entry of streamLogicalEntries(rl, () => scannedCount++)) {
      const rawLine = entry.rawLine;

      if (!rawLine.toLowerCase().includes(lowerQuery)) {
        continue;
      }

      const parsed = parseLogLine(rawLine);
      if (!matchesSeverity(parsed.severity, severityFilter)) {
        continue;
      }

      matchedCount++;

      if (matches.length < maxMatches) {
        const finalLine = redact ? redactSecrets(parsed.message) : parsed.message;
        matches.push({
          lineNumber: entry.lineNumber,
          severity: parsed.severity,
          timestamp: parsed.timestamp,
          line: finalLine.length > 500 ? `${finalLine.substring(0, 500)}...` : finalLine
        });
      } else {
        truncated = true;
        break;
      }
    }
  } finally {
    rl.close();
    fileStream.destroy();
  }

  return {
    matches,
    matchedCount,
    scannedCount,
    truncated
  };
}
