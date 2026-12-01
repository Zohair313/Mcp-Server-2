import { describe, it, expect } from "vitest";
import { redactSecrets } from "../src/utils/redactor.js";

describe("Secret Redaction", () => {
  it("masks Bearer tokens", () => {
    const raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID";
    const redacted = redactSecrets(raw);
    expect(redacted).toBe("Authorization: Bearer [REDACTED_BEARER_TOKEN]");
  });

  it("masks OpenAI, Anthropic and Stripe sk- API keys", () => {
    const raw1 = "Failed with key sk-1234567890abcdef1234567890abcdef";
    expect(redactSecrets(raw1)).toBe("Failed with key [REDACTED_API_KEY]");

    const raw2 = "Using key sk-live-abc123def456ghi789jkl012mno";
    expect(redactSecrets(raw2)).toBe("Using key [REDACTED_API_KEY]");

    const raw3 = `Anthropic key sk-ant-${"api03-abcdefghijklmnopqrstuvwxyz12345"}`;
    expect(redactSecrets(raw3)).toBe("Anthropic key [REDACTED_API_KEY]");
  });

  it("masks Google Cloud / Firebase API keys (AIza...)", () => {
    const raw = "Request failed for key AIzaSyD-1234567890abcdefABCDEF1234567";
    expect(redactSecrets(raw)).toBe("Request failed for key [REDACTED_API_KEY]");
  });

  it("masks GitHub tokens (ghp_ and github_pat_)", () => {
    const raw1 = "Token ghp_1234567890abcdefghijklmnopqrstuvwx is expired";
    expect(redactSecrets(raw1)).toBe("Token [REDACTED_GITHUB_TOKEN] is expired");

    const raw2 = `Using github_pat_${"11ABCD1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghij"}`;
    expect(redactSecrets(raw2)).toBe("Using [REDACTED_GITHUB_TOKEN]");
  });

  it("masks AWS Access Key IDs", () => {
    const raw = `AWS_ACCESS_KEY_ID=AKIA${"IOSFODNN7EXAMPLE"} upload failed`;
    expect(redactSecrets(raw)).toBe("AWS_ACCESS_KEY_ID=[REDACTED_AWS_KEY] upload failed");
  });

  it("masks database connection string passwords", () => {
    const pg = "Error connecting to postgres://admin:super_secret_pw123!@db.internal:5432/production_db";
    expect(redactSecrets(pg)).toBe("Error connecting to postgres://admin:[REDACTED_PASSWORD]@db.internal:5432/production_db");

    const mongoPass = "dummy_test_pw";
    const mongo = `mongodb+srv://app_user:${mongoPass}@cluster0.example.invalid/prod?retryWrites=true`;
    expect(redactSecrets(mongo)).toBe("mongodb+srv://app_user:[REDACTED_PASSWORD]@cluster0.example.invalid/prod?retryWrites=true");

    const mysql = "mysql://root:rootpassword@127.0.0.1:3306/users";
    expect(redactSecrets(mysql)).toBe("mysql://root:[REDACTED_PASSWORD]@127.0.0.1:3306/users");
  });

  it("masks key-value passwords and secrets in JSON/text", () => {
    const json = '{"user": "alice", "password": "SuperSecretPassword123", "apiKey": "xyz-secret-999"}';
    const redacted = redactSecrets(json);
    expect(redacted).not.toContain("SuperSecretPassword123");
    expect(redacted).not.toContain("xyz-secret-999");
    expect(redacted).toContain('"password": "[REDACTED_SECRET]"');
  });

  it("masks email addresses", () => {
    const raw = "Failed login attempt for user john.doe@company.org from IP 10.0.0.1";
    expect(redactSecrets(raw)).toBe("Failed login attempt for user [REDACTED_EMAIL] from IP 10.0.0.1");
  });

  it("leaves standard logs without secrets intact", () => {
    const raw = "2026-11-30T10:00:00Z [INFO] Server started listening on port 3000";
    expect(redactSecrets(raw)).toBe(raw);
  });
});
