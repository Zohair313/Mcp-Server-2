import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { validateLogPath, validateSubdirPath, resolveBaseLogsDir } from "../src/utils/pathGuard.js";
import { LogTriageError } from "../src/utils/errors.js";

describe("Path Guard & Security Validation", () => {
  let tempBaseDir: string;
  let logsDir: string;
  let outsideDir: string;
  let junctionCreated = false;

  beforeAll(async () => {
    tempBaseDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mcp-test-guard-"));
    logsDir = path.join(tempBaseDir, "logs");
    outsideDir = path.join(tempBaseDir, "outside");

    await fs.promises.mkdir(logsDir, { recursive: true });
    await fs.promises.mkdir(outsideDir, { recursive: true });

    // Create valid files
    await fs.promises.writeFile(path.join(logsDir, "app.log"), "2026-11-30 INFO ok\n", "utf8");
    await fs.promises.writeFile(path.join(logsDir, "app.jsonl"), '{"msg":"test"}\n', "utf8");

    // Create outside file
    await fs.promises.writeFile(path.join(outsideDir, ".env"), "SECRET_KEY=12345\n", "utf8");
    await fs.promises.writeFile(path.join(outsideDir, "outside.log"), "sensitive outside log\n", "utf8");
    await fs.promises.writeFile(path.join(tempBaseDir, "secret.log"), "top secret\n", "utf8");

    // 1. Create a directory junction inside logsDir pointing to outsideDir (works on Windows without elevation)
    try {
      await fs.promises.symlink(
        outsideDir,
        path.join(logsDir, "junction-outside"),
        os.platform() === "win32" ? "junction" : "dir"
      );
      junctionCreated = true;
    } catch {
      junctionCreated = false;
    }

    // 2. Try file symlink if OS/permissions permit
    try {
      await fs.promises.symlink(
        path.join(tempBaseDir, "secret.log"),
        path.join(logsDir, "symlink-outside.log"),
        "file"
      );
    } catch {
      // Handled gracefully if non-elevated
    }
  });

  afterAll(async () => {
    try {
      await fs.promises.rm(tempBaseDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  it("resolves canonical base directory correctly", async () => {
    const resolved = await resolveBaseLogsDir(logsDir);
    expect(resolved).toBeTruthy();
    expect(fs.existsSync(resolved)).toBe(true);
  });

  it("allows valid log files inside logs directory", async () => {
    const valid = await validateLogPath(logsDir, "app.log");
    expect(valid.fileName).toBe("app.log");
    expect(valid.relativePath).toBe("app.log");
    expect(valid.sizeBytes).toBeGreaterThan(0);
  });

  it("blocks directory traversal attacks (../.env)", async () => {
    try {
      await validateLogPath(logsDir, "../outside/.env");
      expect.fail("Should have thrown BLOCKED_PATH");
    } catch (err) {
      expect(err).toBeInstanceOf(LogTriageError);
      expect((err as LogTriageError).code).toBe("BLOCKED_PATH");
    }
  });

  it("blocks directory traversal with multiple levels (../../)", async () => {
    try {
      await validateLogPath(logsDir, "../../etc/passwd.log");
      expect.fail("Should have thrown BLOCKED_PATH");
    } catch (err) {
      expect(err).toBeInstanceOf(LogTriageError);
      expect((err as LogTriageError).code).toBe("BLOCKED_PATH");
    }
  });

  it("blocks symlink/junction escape pointing outside allowed logs directory", async () => {
    if (junctionCreated) {
      // Accessing a log file through the junction that resolves outside
      try {
        await validateLogPath(logsDir, "junction-outside/outside.log");
        expect.fail("Should have thrown BLOCKED_PATH on junction escape");
      } catch (err) {
        expect(err).toBeInstanceOf(LogTriageError);
        expect((err as LogTriageError).code).toBe("BLOCKED_PATH");
      }
    }
  });

  it("blocks unsupported file extensions (.env, .sh, .exe)", async () => {
    const fakeSh = path.join(logsDir, "script.sh");
    await fs.promises.writeFile(fakeSh, "#!/bin/bash\n");

    try {
      await validateLogPath(logsDir, "script.sh");
      expect.fail("Should have thrown UNSUPPORTED_FILE");
    } catch (err) {
      expect(err).toBeInstanceOf(LogTriageError);
      expect((err as LogTriageError).code).toBe("UNSUPPORTED_FILE");
    }
  });

  it("throws FILE_NOT_FOUND when file does not exist", async () => {
    try {
      await validateLogPath(logsDir, "non-existent.log");
      expect.fail("Should have thrown FILE_NOT_FOUND");
    } catch (err) {
      expect(err).toBeInstanceOf(LogTriageError);
      expect((err as LogTriageError).code).toBe("FILE_NOT_FOUND");
    }
  });

  it("rejects empty paths or null byte injection", async () => {
    await expect(validateLogPath(logsDir, "")).rejects.toMatchObject({
      code: "INVALID_INPUT"
    });
    await expect(validateLogPath(logsDir, "app.log\0.txt")).rejects.toMatchObject({
      code: "INVALID_INPUT"
    });
  });

  it("validates subdirectories correctly", async () => {
    const sub = path.join(logsDir, "service-a");
    await fs.promises.mkdir(sub, { recursive: true });

    const validSub = await validateSubdirPath(logsDir, "service-a");
    expect(validSub.relativeDir).toBe("service-a");

    // Traversal subdir
    await expect(validateSubdirPath(logsDir, "../outside")).rejects.toMatchObject({
      code: "BLOCKED_PATH"
    });

    // Non-existent subdir
    await expect(validateSubdirPath(logsDir, "missing-dir")).rejects.toMatchObject({
      code: "FILE_NOT_FOUND"
    });

    if (junctionCreated) {
      // Subdirectory junction escaping base dir
      await expect(validateSubdirPath(logsDir, "junction-outside")).rejects.toMatchObject({
        code: "BLOCKED_PATH"
      });
    }
  });
});
