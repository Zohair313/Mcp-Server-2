import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { parseLogsDir, createServer } from "../src/index.js";
import { formatToolError, handleToolError, LogTriageError } from "../src/utils/errors.js";
import { validateLogPath, validateSubdirPath, resolveBaseLogsDir } from "../src/utils/pathGuard.js";
import { redactSecrets } from "../src/utils/redactor.js";
import { ListLogsInputSchema } from "../src/tools/listLogs.js";
import { TriageLogInputSchema } from "../src/tools/triageLog.js";
import { SearchLogsInputSchema } from "../src/tools/searchLogs.js";
import {
  parseLogLine,
  matchesSeverity,
  generateSignature,
  streamTriageLogFile,
  streamSearchLogFile
} from "../src/utils/logParser.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { DEFAULT_LOGS_DIR, MAX_FILE_READ_BYTES, MAX_OUTPUT_BYTES } from "../src/config/guardrails.js";

describe("Deep Unit Testing - Comprehensive Guardrail & Edge Case Suite", () => {
  let tempDir: string;
  let logsDir: string;

  beforeAll(async () => {
    tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mcp-deep-test-"));
    logsDir = path.join(tempDir, "logs");
    await fs.promises.mkdir(logsDir, { recursive: true });
  });

  afterAll(async () => {
    try {
      await fs.promises.rm(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  // -------------------------------------------------------------
  // 1. Error Formatting & Error Class Tests
  // -------------------------------------------------------------
  describe("Errors & Error Handlers", () => {
    it("formats tool error with custom code, message, and details", () => {
      const err = formatToolError("INVALID_INPUT", "Invalid schema", true, { field: "filePath" });
      expect(err.isError).toBe(true);
      expect(err.content).toHaveLength(1);
      const parsed = JSON.parse(err.content[0].text);
      expect(parsed.error.code).toBe("INVALID_INPUT");
      expect(parsed.error.message).toBe("Invalid schema");
      expect(parsed.error.retryable).toBe(true);
      expect(parsed.error.details).toEqual({ field: "filePath" });
    });

    it("formats tool error without details when details omitted", () => {
      const err = formatToolError("FILE_NOT_FOUND", "File missing", false);
      const parsed = JSON.parse(err.content[0].text);
      expect(parsed.error.details).toBeUndefined();
    });

    it("handles LogTriageError in handleToolError", () => {
      const customErr = new LogTriageError("BLOCKED_PATH", "Escape attempt", false, { attempted: "../secret" });
      const res = handleToolError(customErr);
      expect(res.isError).toBe(true);
      const parsed = JSON.parse(res.content[0].text);
      expect(parsed.error.code).toBe("BLOCKED_PATH");
      expect(parsed.error.details).toEqual({ attempted: "../secret" });
    });

    it("handles standard Error and unknown types in handleToolError", () => {
      const standardErr = new Error("Disk read failure");
      const res1 = handleToolError(standardErr);
      const parsed1 = JSON.parse(res1.content[0].text);
      expect(parsed1.error.code).toBe("INTERNAL_ERROR");
      expect(parsed1.error.message).toBe("Disk read failure");

      const res2 = handleToolError("String error exception");
      const parsed2 = JSON.parse(res2.content[0].text);
      expect(parsed2.error.code).toBe("INTERNAL_ERROR");
      expect(parsed2.error.message).toBe("String error exception");
    });
  });

  // -------------------------------------------------------------
  // 2. CLI Argument Parsing Tests
  // -------------------------------------------------------------
  describe("CLI Argument Parser (parseLogsDir)", () => {
    const origEnv = process.env.LOGS_DIR;

    afterAll(() => {
      if (origEnv !== undefined) {
        process.env.LOGS_DIR = origEnv;
      } else {
        delete process.env.LOGS_DIR;
      }
    });

    it("parses --logs-dir <path>", () => {
      const res = parseLogsDir(["node", "index.js", "--logs-dir", "./custom-logs"]);
      expect(res).toBe(path.resolve(process.cwd(), "./custom-logs"));
    });

    it("parses -d <path>", () => {
      const res = parseLogsDir(["node", "index.js", "-d", "/var/log/app"]);
      expect(res).toBe(path.resolve(process.cwd(), "/var/log/app"));
    });

    it("parses --logs-dir=<path>", () => {
      const res = parseLogsDir(["node", "index.js", "--logs-dir=D:/app/logs"]);
      expect(res).toBe(path.resolve(process.cwd(), "D:/app/logs"));
    });

    it("reads LOGS_DIR environment variable when no flag passed", () => {
      delete process.env.LOGS_DIR;
      process.env.LOGS_DIR = "./env-logs";
      const res = parseLogsDir(["node", "index.js"]);
      expect(res).toBe(path.resolve(process.cwd(), "./env-logs"));
    });

    it("falls back to DEFAULT_LOGS_DIR when neither flag nor env is provided", () => {
      delete process.env.LOGS_DIR;
      const res = parseLogsDir(["node", "index.js"]);
      expect(res).toBe(DEFAULT_LOGS_DIR);
    });
  });

  // -------------------------------------------------------------
  // 3. Path Guard Deep Edge Cases
  // -------------------------------------------------------------
  describe("Path Guard Edge Cases", () => {
    it("rejects when target path is a directory instead of a regular file", async () => {
      const subDir = path.join(logsDir, "subfolder.log"); // directory named with .log extension
      await fs.promises.mkdir(subDir, { recursive: true });

      try {
        await validateLogPath(logsDir, "subfolder.log");
        expect.fail("Should have thrown INVALID_INPUT");
      } catch (err) {
        expect(err).toBeInstanceOf(LogTriageError);
        expect((err as LogTriageError).code).toBe("INVALID_INPUT");
        expect((err as LogTriageError).message).toContain("not a regular file");
      }
    });

    it("rejects when target subdirectory in validateSubdirPath is a file", async () => {
      const fileAsDir = path.join(logsDir, "notadir.txt");
      await fs.promises.writeFile(fileAsDir, "hello");

      try {
        await validateSubdirPath(logsDir, "notadir.txt");
        expect.fail("Should have thrown INVALID_INPUT");
      } catch (err) {
        expect(err).toBeInstanceOf(LogTriageError);
        expect((err as LogTriageError).code).toBe("INVALID_INPUT");
        expect((err as LogTriageError).message).toContain("not a directory");
      }
    });

    it("rejects file exceeding MAX_FILE_READ_BYTES", async () => {
      // Mock stat size to exceed MAX_FILE_READ_BYTES
      const fakeFile = path.join(logsDir, "huge-dummy.log");
      await fs.promises.writeFile(fakeFile, "x");

      const origStat = fs.promises.stat;
      // Temporarily override stat to simulate huge file size
      (fs.promises as any).stat = async (p: string) => {
        const s = await origStat(p);
        return {
          ...s,
          isFile: () => true,
          isDirectory: () => false,
          size: MAX_FILE_READ_BYTES + 1024,
          mtime: s.mtime
        };
      };

      try {
        await validateLogPath(logsDir, "huge-dummy.log");
        expect.fail("Should have thrown INVALID_INPUT for file size");
      } catch (err) {
        expect(err).toBeInstanceOf(LogTriageError);
        expect((err as LogTriageError).code).toBe("INVALID_INPUT");
        expect((err as LogTriageError).message).toContain("exceeds maximum allowed size");
      } finally {
        (fs.promises as any).stat = origStat;
      }
    });
  });

  // -------------------------------------------------------------
  // 4. Redactor Deep Edge Cases
  // -------------------------------------------------------------
  describe("Redactor Advanced Patterns", () => {
    it("masks Redis and AMQP connection strings with symbols", () => {
      const redis = "Connecting to rediss://default:p%40ss_w0rd!123@redis-cluster.internal:6379/0";
      expect(redactSecrets(redis)).toBe("Connecting to rediss://default:[REDACTED_PASSWORD]@redis-cluster.internal:6379/0");

      const amqp = "amqps://guest:guest_pass!@rabbit.node:5671/vhost";
      expect(redactSecrets(amqp)).toBe("amqps://guest:[REDACTED_PASSWORD]@rabbit.node:5671/vhost");
    });

    it("masks emails with plus addressing and subdomains", () => {
      const log = "Alert sent to dev.ops+urgent-prod@mail.corp.co.uk successfully";
      expect(redactSecrets(log)).toBe("Alert sent to [REDACTED_EMAIL] successfully");
    });

    it("masks client_secret and accessToken in logs", () => {
      const json = '{"client_secret": "sec_999988887777", "access_token": "tok_111122223333"}';
      const redacted = redactSecrets(json);
      expect(redacted).not.toContain("sec_999988887777");
      expect(redacted).not.toContain("tok_111122223333");
      expect(redacted).toContain('"client_secret": "[REDACTED_SECRET]"');
      expect(redacted).toContain('"access_token": "[REDACTED_SECRET]"');
    });

    it("handles empty or falsy inputs gracefully", () => {
      expect(redactSecrets("")).toBe("");
      expect(redactSecrets(undefined as any)).toBe("");
    });
  });

  // -------------------------------------------------------------
  // 5. Log Parser & Severity Level Hierarchy
  // -------------------------------------------------------------
  describe("Log Parser Levels & Queries", () => {
    it("correctly matches severities across filter types", () => {
      // INFO filter matches INFO, WARN, ERROR
      expect(matchesSeverity("INFO", "INFO")).toBe(true);
      expect(matchesSeverity("WARN", "INFO")).toBe(true);
      expect(matchesSeverity("ERROR", "INFO")).toBe(true);
      expect(matchesSeverity("DEBUG", "INFO")).toBe(false);

      // WARN filter matches WARN, ERROR
      expect(matchesSeverity("WARN", "WARN")).toBe(true);
      expect(matchesSeverity("ERROR", "WARN")).toBe(true);
      expect(matchesSeverity("INFO", "WARN")).toBe(false);

      // ERROR filter matches only ERROR
      expect(matchesSeverity("ERROR", "ERROR")).toBe(true);
      expect(matchesSeverity("WARN", "ERROR")).toBe(false);

      // ALL filter matches everything
      expect(matchesSeverity("DEBUG", "ALL")).toBe(true);
    });

    it("parses GCP / Cloud Logging severity strings (CRITICAL, NOTICE, TRACE)", () => {
      const crit = parseLogLine(JSON.stringify({ severity: "CRITICAL", msg: "Core failure" }));
      expect(crit.severity).toBe("ERROR");

      const notice = parseLogLine(JSON.stringify({ severity: "NOTICE", msg: "Service scale up" }));
      expect(notice.severity).toBe("INFO");

      const trace = parseLogLine(JSON.stringify({ severity: "TRACE", msg: "Entering loop" }));
      expect(trace.severity).toBe("DEBUG");
    });

    it("parses Pino level numbers (60 = fatal, 40 = warn, 20 = debug)", () => {
      const fatal = parseLogLine(JSON.stringify({ level: 60, msg: "Fatal exit" }));
      expect(fatal.severity).toBe("ERROR");

      const warn = parseLogLine(JSON.stringify({ level: 40, msg: "Slow query" }));
      expect(warn.severity).toBe("WARN");

      const debug = parseLogLine(JSON.stringify({ level: 20, msg: "Cache miss" }));
      expect(debug.severity).toBe("DEBUG");
    });

    it("extracts error stack from Bunyan/Winston err object without losing context", () => {
      const bunyan = parseLogLine(JSON.stringify({
        level: 50,
        err: { message: "SQL timeout", stack: "Error: SQL timeout\n  at db.js:10:5" }
      }));
      expect(bunyan.severity).toBe("ERROR");
      expect(bunyan.message).toContain("Error: SQL timeout -> at db.js:10:5");
    });

    it("supports query keyword filtering in streamTriageLogFile", async () => {
      const queryLog = path.join(logsDir, "query-test.log");
      await fs.promises.writeFile(
        queryLog,
        [
          "2026-11-30T10:00:00Z [ERROR] UserAuth failed for user alice",
          "2026-11-30T10:00:01Z [ERROR] PaymentGateway timeout",
          "2026-11-30T10:00:02Z [ERROR] UserAuth failed for user bob"
        ].join("\n") + "\n"
      );

      const result = await streamTriageLogFile({
        filePath: queryLog,
        relativePath: "query-test.log",
        severity: "ERROR",
        query: "UserAuth"
      });

      expect(result.metadata.matchedCount).toBe(2);
      expect(result.recentEntries).toHaveLength(2);
      expect(result.recentEntries.every((e) => e.message.includes("UserAuth"))).toBe(true);
    });

    it("enforces strict MAX_OUTPUT_BYTES cap and sets truncated: true", async () => {
      const capLog = path.join(logsDir, "byte-cap.log");
      // Generate 200 large error lines
      const lines: string[] = [];
      for (let i = 0; i < 200; i++) {
        lines.push(`2026-11-30T10:00:${(i % 60).toString().padStart(2, "0")}Z [ERROR] Exception in worker index=${i} description="A".repeat(200)`);
      }
      await fs.promises.writeFile(capLog, lines.join("\n") + "\n");

      const result = await streamTriageLogFile({
        filePath: capLog,
        relativePath: "byte-cap.log",
        severity: "ERROR",
        maxLines: 200
      });

      expect(result.metadata.truncated).toBe(true);
      const serialized = JSON.stringify(result);
      // Serialized JSON should be safely bounded around the budget
      expect(serialized.length).toBeLessThanOrEqual(MAX_OUTPUT_BYTES + 4096);
    });
  });

  // -------------------------------------------------------------
  // 6. Strict Zod Schema Rejection on Tools
  // -------------------------------------------------------------
  describe("Strict Tool Input Validation (Zod .strict())", () => {
    let client: Client;
    let closeServer: () => Promise<void>;

    beforeAll(async () => {
      const { server } = await createServer(logsDir);
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      client = new Client({ name: "deep-test-client", version: "1.0.0" }, { capabilities: {} });

      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport)
      ]);

      closeServer = async () => {
        await client.close();
        await server.close();
      };
    });

    afterAll(async () => {
      if (closeServer) await closeServer();
    });

    it("enforces strict Zod schema rejection on unexpected extra keys", () => {
      const listRes = ListLogsInputSchema.safeParse({ unknownProp: "illegal" });
      expect(listRes.success).toBe(false);
      if (!listRes.success) {
        expect(listRes.error.errors[0].code).toBe("unrecognized_keys");
      }

      const triageRes = TriageLogInputSchema.safeParse({ filePath: "app.log", illegalKey: 123 });
      expect(triageRes.success).toBe(false);
      if (!triageRes.success) {
        expect(triageRes.error.errors[0].code).toBe("unrecognized_keys");
      }

      const searchRes = SearchLogsInputSchema.safeParse({ query: "term", illegalKey: "val" });
      expect(searchRes.success).toBe(false);
      if (!searchRes.success) {
        expect(searchRes.error.errors[0].code).toBe("unrecognized_keys");
      }
    });

    it("rejects triage_log_file with out-of-bound maxLines (0 or 500) via client", async () => {
      const resLow = await client.callTool({
        name: "triage_log_file",
        arguments: { filePath: "dummy.log", maxLines: 0 }
      });
      expect(resLow.isError).toBe(true);
      expect((resLow.content[0] as any).text).toContain("Number must be greater than or equal to 1");

      const resHigh = await client.callTool({
        name: "triage_log_file",
        arguments: { filePath: "dummy.log", maxLines: 500 }
      });
      expect(resHigh.isError).toBe(true);
      expect((resHigh.content[0] as any).text).toContain("Number must be less than or equal to 200");
    });

    it("rejects search_across_logs with empty query string via client", async () => {
      const res = await client.callTool({
        name: "search_across_logs",
        arguments: { query: "" }
      });
      expect(res.isError).toBe(true);
      expect((res.content[0] as any).text).toContain("String must contain at least 1 character");
    });
  });
});
