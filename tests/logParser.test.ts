import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import {
  streamTriageLogFile,
  streamSearchLogFile,
  generateSignature,
  parseLogLine
} from "../src/utils/logParser.js";

describe("Log Parser & Triage Engine", () => {
  let tempDir: string;
  let testLogFile: string;
  let jsonlLogFile: string;
  let largeLogFile: string;
  let hugeLineLogFile: string;

  beforeAll(async () => {
    tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mcp-test-parser-"));
    testLogFile = path.join(tempDir, "service.log");
    jsonlLogFile = path.join(tempDir, "service.jsonl");
    largeLogFile = path.join(tempDir, "large.log");
    hugeLineLogFile = path.join(tempDir, "huge-line.log");

    // 1. Plain text log with duplicate errors differing only by timestamp, UUID, IP, and port
    const plainLines = [
      "2026-11-30T10:00:01Z [INFO] Server started on port 8080",
      "2026-11-30T10:00:02Z [WARN] High memory usage detected: 85%",
      "2026-11-30T10:00:03Z [ERROR] Failed to connect to db at 192.168.1.10:5432 - reqId: e5b14f82-7f28-4e89-8d3e-001 with secret key sk-abc123456789012345678901",
      "2026-11-30T10:00:04Z [ERROR] Failed to connect to db at 192.168.1.10:5432 - reqId: a8b23c44-5d67-4e88-9f12-002 with secret key sk-def123456789012345678902",
      "2026-11-30T10:00:05Z [ERROR] Failed to connect to db at 192.168.1.10:5432 - reqId: f9c34d55-6e78-4f99-0a23-003 with secret key sk-ghi123456789012345678903",
      "2026-11-30T10:00:06Z [ERROR] Unhandled rejection: NullPointer in UserProfile:42",
      "2026-11-30T10:00:07Z [INFO] Health check ok"
    ];
    await fs.promises.writeFile(testLogFile, plainLines.join("\n") + "\n", "utf8");

    // 2. JSONL log
    const jsonLines = [
      JSON.stringify({ time: "2026-11-30T10:01:00Z", level: 30, msg: "app booted" }),
      JSON.stringify({ time: "2026-11-30T10:01:01Z", level: 50, msg: "Payment failed for user admin@test.com", err: { message: "Card declined" } }),
      JSON.stringify({ time: "2026-11-30T10:01:02Z", level: 50, msg: "Payment failed for user client@test.com", err: { message: "Card declined" } }),
      JSON.stringify({ time: "2026-11-30T10:01:03Z", level: 40, msg: "Database connection slow: took 320ms" })
    ];
    await fs.promises.writeFile(jsonlLogFile, jsonLines.join("\n") + "\n", "utf8");

    // 3. Large log for maxLines and truncation testing
    const manyLines: string[] = [];
    for (let i = 0; i < 300; i++) {
      manyLines.push(`2026-11-30T10:02:${(i % 60).toString().padStart(2, "0")}Z [ERROR] Repetitive failure code=${i % 5} index=${i}`);
    }
    await fs.promises.writeFile(largeLogFile, manyLines.join("\n") + "\n", "utf8");

    // 4. Log file containing an ultra-large minified single JSON line with 50KB payload and massive stack
    const hugeMsg = "Error: cluster connection failed. " + "at handler (/app/server.js:100:15) ".repeat(50);
    const hugeLine = JSON.stringify({
      time: "2026-11-30T10:03:00Z",
      level: 50,
      msg: hugeMsg,
      payload: "x".repeat(30000)
    });
    await fs.promises.writeFile(hugeLineLogFile, hugeLine + "\n", "utf8");
  });

  afterAll(async () => {
    try {
      await fs.promises.rm(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  it("normalizes and generates identical signatures for duplicate error patterns", () => {
    const err1 = "2026-11-30T10:00:03Z [ERROR] Failed to connect to db at 192.168.1.10:5432 - reqId: e5b14f82-7f28-4e89-8d3e-001";
    const err2 = "2026-11-30T10:00:04Z [ERROR] Failed to connect to db at 10.0.0.5:5432 - reqId: f9c34d55-6e78-4f99-0a23-003";

    const sig1 = generateSignature(err1);
    const sig2 = generateSignature(err2);

    expect(sig1).toBe(sig2);
    expect(sig1).toContain("<IP>");
    expect(sig1).toContain("<UUID>");
  });

  it("parses JSON log lines and plain text lines with detected severities", () => {
    const plainErr = parseLogLine("2026-11-30 [ERROR] Out of memory");
    expect(plainErr.severity).toBe("ERROR");

    const plainWarn = parseLogLine("2026-11-30 [WARNING] Deprecated API call");
    expect(plainWarn.severity).toBe("WARN");

    const jsonPino = parseLogLine(JSON.stringify({ level: 50, msg: "Crash in auth", time: "2026-11-30" }));
    expect(jsonPino.severity).toBe("ERROR");
    expect(jsonPino.message).toBe("Crash in auth");
  });

  it("collapses duplicate errors into grouped entries with counts and redacted samples", async () => {
    const triage = await streamTriageLogFile({
      filePath: testLogFile,
      relativePath: "service.log",
      severity: "ERROR",
      groupDuplicates: true,
      redactSecrets: true
    });

    expect(triage.metadata.totalLinesScanned).toBe(7);
    expect(triage.metadata.matchedCount).toBe(4);
    expect(triage.errorGroups).toBeDefined();

    // Out of 4 errors, 3 are connection errors with same signature, 1 is NullPointer
    const topGroup = triage.errorGroups![0];
    expect(topGroup.count).toBe(3);
    expect(topGroup.sample).toContain("[REDACTED_API_KEY]");
    expect(topGroup.sample).not.toContain("sk-abc123456789012345678901");

    const secondGroup = triage.errorGroups![1];
    expect(secondGroup.count).toBe(1);
    expect(secondGroup.sample).toContain("NullPointer in UserProfile:42");
  });

  it("handles JSONL logs and redacts email addresses", async () => {
    const triage = await streamTriageLogFile({
      filePath: jsonlLogFile,
      relativePath: "service.jsonl",
      severity: "ERROR",
      groupDuplicates: true,
      redactSecrets: true
    });

    expect(triage.metadata.matchedCount).toBe(2);
    expect(triage.errorGroups).toBeDefined();
    expect(triage.errorGroups![0].count).toBe(2);
    expect(triage.errorGroups![0].sample).toContain("[REDACTED_EMAIL]");
    expect(triage.errorGroups![0].sample).not.toContain("admin@test.com");
  });

  it("enforces maxLines bounding and flags truncated: true on large files", async () => {
    const maxLines = 10;
    const triage = await streamTriageLogFile({
      filePath: largeLogFile,
      relativePath: "large.log",
      severity: "ERROR",
      maxLines,
      groupDuplicates: true
    });

    expect(triage.metadata.returnedEntries).toBe(maxLines);
    expect(triage.metadata.truncated).toBe(true);
    expect(triage.recentEntries.length).toBe(maxLines);

    // Verify valid serialization and parseability
    const jsonStr = JSON.stringify(triage);
    expect(() => JSON.parse(jsonStr)).not.toThrow();
  });

  it("safely bounds huge single lines without memory blowup or corrupting JSON", async () => {
    const triage = await streamTriageLogFile({
      filePath: hugeLineLogFile,
      relativePath: "huge-line.log",
      severity: "ERROR"
    });

    expect(triage.metadata.totalLinesScanned).toBe(1);
    expect(triage.recentEntries).toHaveLength(1);

    // Bounded snippet length
    const sample = triage.recentEntries[0].message;
    expect(sample.length).toBeLessThanOrEqual(510);
    expect(sample).toContain("...");

    // Serialization must produce clean, valid JSON
    const serialized = JSON.stringify(triage);
    const parsed = JSON.parse(serialized);
    expect(parsed.metadata.filePath).toBe("huge-line.log");
  });

  it("filters accurately by severity level (WARN, ERROR, ALL)", async () => {
    // ALL filter should scan all lines
    const allResult = await streamTriageLogFile({
      filePath: testLogFile,
      relativePath: "service.log",
      severity: "ALL"
    });
    expect(allResult.metadata.matchedCount).toBe(7);

    // WARN filter should match WARN and ERROR lines (5 lines)
    const warnResult = await streamTriageLogFile({
      filePath: testLogFile,
      relativePath: "service.log",
      severity: "WARN"
    });
    expect(warnResult.metadata.matchedCount).toBe(5);

    // ERROR filter should match only ERROR lines (4 lines)
    const errorResult = await streamTriageLogFile({
      filePath: testLogFile,
      relativePath: "service.log",
      severity: "ERROR"
    });
    expect(errorResult.metadata.matchedCount).toBe(4);
  });

  it("searches log files with streamSearchLogFile and redacts matches", async () => {
    const search = await streamSearchLogFile({
      filePath: testLogFile,
      relativePath: "service.log",
      query: "sk-",
      redactSecrets: true,
      maxMatches: 2
    });

    expect(search.matchedCount).toBe(3);
    expect(search.matches.length).toBe(2);
    expect(search.truncated).toBe(true);
    expect(search.matches[0].line).toContain("[REDACTED_API_KEY]");
  });

  it("regression test: preserves both obj.msg and nested err.stack callsite without losing context", () => {
    const jsonWithNestedStack = JSON.stringify({
      time: "2026-11-30T10:00:00Z",
      level: 50,
      msg: "HTTP POST /api/checkout failed",
      err: {
        type: "KnexTimeoutError",
        message: "Timeout acquiring connection from pool",
        code: "ETIMEDOUT",
        stack: "KnexTimeoutError: Timeout acquiring connection\n  at acquireConn (/app/node_modules/knex/client.js:100:15)\n  at QueryBuilder.execute (/app/services/order.ts:45:20)"
      }
    });

    const parsed = parseLogLine(jsonWithNestedStack);
    expect(parsed.severity).toBe("ERROR");
    // HTTP route / intent must be preserved
    expect(parsed.message).toContain("HTTP POST /api/checkout failed");
    // Nested exception class and root cause must be preserved
    expect(parsed.message).toContain("KnexTimeoutError: Timeout acquiring connection");
    // Caller stack frame callsite must be preserved
    expect(parsed.message).toContain("at QueryBuilder.execute (/app/services/order.ts:45:20)");

    // Signature must normalize file/line paths so identical callsite errors collapse together
    const sig = generateSignature(jsonWithNestedStack);
    expect(sig).toContain("<FILE:LINE>");
    expect(sig).not.toContain("/app/services/order.ts:45:20");
  });

  it("ensures errorGroups are sorted by highest frequency count descending and capped at maxLines", async () => {
    const cappedResult = await streamTriageLogFile({
      filePath: largeLogFile,
      relativePath: "large.log",
      severity: "ERROR",
      maxLines: 3,
      groupDuplicates: true
    });

    expect(cappedResult.errorGroups).toBeDefined();
    expect(cappedResult.errorGroups!.length).toBeLessThanOrEqual(3);
    expect(cappedResult.metadata.truncated).toBe(true);

    // Verify strictly descending order
    for (let i = 0; i < cappedResult.errorGroups!.length - 1; i++) {
      expect(cappedResult.errorGroups![i].count).toBeGreaterThanOrEqual(
        cappedResult.errorGroups![i + 1].count
      );
    }
  });

  it("correctly parses Google glog format (I=INFO, W=WARN, E=ERROR)", () => {
    const infoLine = parseLogLine("I1127 10:30:40.715471 51 http_helpers.go:748] URL: https://example.com");
    expect(infoLine.severity).toBe("INFO");
    expect(infoLine.timestamp).toBe("10:30:40.715471");

    const warnLine = parseLogLine("W1127 10:30:40.715471 51 http_helpers.go:748] Retry count exceeded");
    expect(warnLine.severity).toBe("WARN");

    const errorLine = parseLogLine("E1127 10:30:40.715471 51 http_helpers.go:748] Connection refused");
    expect(errorLine.severity).toBe("ERROR");
  });

  it("buffers and attaches multi-line plain-text stack traces to their parent error", async () => {
    const multiLineLog = path.join(tempDir, "multiline.log");
    const lines = [
      "2026-11-30T10:00:00Z [INFO] Server booted",
      "2026-11-30T10:00:01Z [ERROR] UncaughtException: Connection pool exhausted",
      "    at acquireConnection (/app/src/db.ts:100:15)",
      "    at async handleQuery (/app/src/server.ts:45:10)",
      "2026-11-30T10:00:02Z [INFO] Resumed"
    ];
    await fs.promises.writeFile(multiLineLog, lines.join("\n") + "\n");

    const result = await streamTriageLogFile({
      filePath: multiLineLog,
      relativePath: "multiline.log",
      severity: "ERROR"
    });

    expect(result.metadata.matchedCount).toBe(1);
    expect(result.metadata.totalLinesScanned).toBe(5);
    expect(result.errorGroups).toHaveLength(1);

    const group = result.errorGroups![0];
    expect(group.sample).toContain("UncaughtException: Connection pool exhausted");
    expect(group.sample).toContain("at acquireConnection (/app/src/db.ts:100:15)");
    expect(group.sample).toContain("at async handleQuery (/app/src/server.ts:45:10)");
    expect(group.signature).toContain("<FILE:LINE>");
  });
});
