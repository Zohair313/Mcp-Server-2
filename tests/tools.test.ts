import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/index.js";

describe("MCP Tools & Resources End-to-End", () => {
  let tempLogsDir: string;
  let client: Client;
  let closeServer: () => Promise<void>;

  beforeAll(async () => {
    tempLogsDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mcp-test-tools-"));
    const nestedDir = path.join(tempLogsDir, "services");
    await fs.promises.mkdir(nestedDir, { recursive: true });

    // Seed test log files
    await fs.promises.writeFile(
      path.join(tempLogsDir, "api.log"),
      [
        "2026-11-30T10:00:00Z [INFO] API Gateway started",
        "2026-11-30T10:00:01Z [ERROR] DB_CONN_ERR: Failed to connect to postgres://app_user:s3cr3tPassword@10.0.0.1:5432/core",
        "2026-11-30T10:00:02Z [ERROR] DB_CONN_ERR: Failed to connect to postgres://app_user:s3cr3tPassword@10.0.0.1:5432/core",
        "2026-11-30T10:00:03Z [WARN] Retrying connection attempt 2 of 5"
      ].join("\n") + "\n",
      "utf8"
    );

    await fs.promises.writeFile(
      path.join(nestedDir, "worker.log"),
      [
        "2026-11-30T10:00:05Z [INFO] Worker polling queue",
        "2026-11-30T10:00:06Z [ERROR] Job failed with key sk-prod999888777666555444333222",
        "2026-11-30T10:00:07Z [INFO] Worker idle"
      ].join("\n") + "\n",
      "utf8"
    );

    // Non-log file that should be ignored
    await fs.promises.writeFile(path.join(tempLogsDir, "notes.pdf"), "binary dummy", "utf8");

    // Initialize MCP server and client pair
    const { server } = await createServer(tempLogsDir);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    client = new Client({ name: "test-client", version: "1.0.0" }, { capabilities: {} });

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
    try {
      if (closeServer) await closeServer();
      await fs.promises.rm(tempLogsDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  it("registers list_log_files, triage_log_file, search_across_logs, and resources", async () => {
    const tools = await client.listTools();
    const toolNames = tools.tools.map((t) => t.name);
    expect(toolNames).toContain("list_log_files");
    expect(toolNames).toContain("triage_log_file");
    expect(toolNames).toContain("search_across_logs");

    const resources = await client.listResources();
    const resourceUris = resources.resources.map((r) => r.uri);
    expect(resourceUris).toContain("triage://checklist");
  });

  it("reads triage://checklist resource successfully", async () => {
    const res = await client.readResource({ uri: "triage://checklist" });
    expect(res.contents).toHaveLength(1);
    expect(res.contents[0].mimeType).toBe("text/markdown");
    expect((res.contents[0] as any).text).toContain("Deterministic Log Triage & Root Cause Analysis Guide");
  });

  it("lists only allowed log files and excludes unsupported extensions", async () => {
    const res = await client.callTool({
      name: "list_log_files",
      arguments: {}
    });

    expect(res.isError).toBeFalsy();
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.totalFiles).toBe(1); // api.log at root
    expect(parsed.files[0].relativePath).toBe("api.log");
    // notes.pdf must be excluded
    const filenames = parsed.files.map((f: any) => f.fileName);
    expect(filenames).not.toContain("notes.pdf");
  });

  it("lists log files inside a subdirectory", async () => {
    const res = await client.callTool({
      name: "list_log_files",
      arguments: { subdir: "services" }
    });

    expect(res.isError).toBeFalsy();
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.totalFiles).toBe(1);
    expect(parsed.files[0].relativePath).toBe("services/worker.log");
  });

  it("blocks directory traversal in list_log_files with isError: true and BLOCKED_PATH", async () => {
    const res = await client.callTool({
      name: "list_log_files",
      arguments: { subdir: "../outside" }
    });

    expect(res.isError).toBe(true);
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.error.code).toBe("BLOCKED_PATH");
    expect(parsed.error.retryable).toBe(false);
  });

  it("triages a log file, collapses duplicates, and redacts DB passwords", async () => {
    const res = await client.callTool({
      name: "triage_log_file",
      arguments: {
        filePath: "api.log",
        severity: "ERROR",
        groupDuplicates: true,
        redactSecrets: true
      }
    });

    expect(res.isError).toBeFalsy();
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.metadata.matchedCount).toBe(2);
    expect(parsed.errorGroups).toBeDefined();
    expect(parsed.errorGroups).toHaveLength(1); // Both DB_CONN_ERR lines collapsed into 1 group
    expect(parsed.errorGroups[0].count).toBe(2);

    // Password must be masked
    expect(parsed.errorGroups[0].sample).toContain("postgres://app_user:[REDACTED_PASSWORD]@10.0.0.1:5432/core");
    expect(parsed.errorGroups[0].sample).not.toContain("s3cr3tPassword");
  });

  it("returns isError: true and FILE_NOT_FOUND on missing log file", async () => {
    const res = await client.callTool({
      name: "triage_log_file",
      arguments: { filePath: "does-not-exist.log" }
    });

    expect(res.isError).toBe(true);
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.error.code).toBe("FILE_NOT_FOUND");
    expect(parsed.error.message).toContain("does-not-exist.log");
  });

  it("returns isError: true and BLOCKED_PATH on path traversal in triage_log_file", async () => {
    const res = await client.callTool({
      name: "triage_log_file",
      arguments: { filePath: "../.env" }
    });

    expect(res.isError).toBe(true);
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.error.code).toBe("BLOCKED_PATH");
  });

  it("returns isError: true and UNSUPPORTED_FILE on invalid file extension", async () => {
    const res = await client.callTool({
      name: "triage_log_file",
      arguments: { filePath: "notes.pdf" }
    });

    expect(res.isError).toBe(true);
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.error.code).toBe("UNSUPPORTED_FILE");
  });

  it("searches across logs, finds occurrences across files, and redacts secrets", async () => {
    const res = await client.callTool({
      name: "search_across_logs",
      arguments: {
        query: "failed",
        severity: "ALL",
        redactSecrets: true
      }
    });

    expect(res.isError).toBeFalsy();
    const parsed = JSON.parse((res.content[0] as any).text);
    expect(parsed.metadata.totalMatches).toBeGreaterThanOrEqual(3);

    // Check worker.log match has sk- key redacted
    const workerResults = parsed.results.find((r: any) => r.file.includes("worker.log"));
    expect(workerResults).toBeDefined();
    expect(workerResults.matches[0].line).toContain("[REDACTED_API_KEY]");
    expect(workerResults.matches[0].line).not.toContain("sk-prod999888777666555444333222");
  });
});
