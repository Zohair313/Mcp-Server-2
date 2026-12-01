# log-triage-mcp

> Production-ready Model Context Protocol (MCP) server for safe, read-only, deterministic log triage, duplicate error clustering, secret redaction, and summarization.

[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-blue.svg)](https://www.typescriptlang.org/)
[![Model Context Protocol](https://img.shields.io/badge/MCP-SDK%201.32-green.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 1. Problem Solves

Developers debugging production or local logs (Node.js/Fastify/Express, PM2, Docker, .NET, Python, Go) frequently paste thousands of raw log lines into AI prompts. This causes:
- Context window bloat & high token costs: Massive repeating stack traces drown out the prompt context.
- Accidental credential exposure: Hardcoded tokens, API keys, database connection strings, and user emails leak into external LLM prompts.
- Signal-to-noise ratio degradation: Hundreds of duplicate connection timeout messages obscure the initial root cause.

`log-triage-mcp` acts as a safe, read-only, deterministic triage filter. It inspects log files locally, clusters duplicate error signatures, scrubs credentials and PII, bounds payload sizes, and returns structured metadata to MCP-enabled AI clients.

---

## 2. Architecture & Security Guardrails

```
log-triage-mcp/
├── src/
│   ├── index.ts               # CLI entrypoint, argument parsing, stdio transport
│   ├── config/
│   │   └── guardrails.ts      # Centralized limits, extensions, byte budgets
│   ├── utils/
│   │   ├── pathGuard.ts       # Canonical realpath validation & symlink escape guards
│   │   ├── redactor.ts        # Regex credential scrubbing (API keys, DB strings, emails)
│   │   ├── logParser.ts       # Stream-safe reader, duplicate error clustering, caps
│   │   └── errors.ts          # Standardized isError tool responses & error codes
│   ├── tools/
│   │   ├── listLogs.ts        # Tool: list_log_files
│   │   ├── triageLog.ts       # Tool: triage_log_file
│   │   └── searchLogs.ts      # Tool: search_across_logs
│   └── resources/
│       └── triageGuide.ts     # Resource: triage://checklist
├── tests/
│   ├── pathGuard.test.ts      # Traversal, symlink blocking, extension enforcement
│   ├── redactor.test.ts       # Key, token, password, and email masking tests
│   ├── logParser.test.ts      # Duplicate error clustering, limits, JSONL/text parsing
│   └── tools.test.ts          # End-to-end MCP protocol tool and resource tests
├── package.json
├── tsconfig.json
└── vitest.config.ts
```

### Strict Security & Protocol Principles
- Zero `stdout` pollution: Pure JSON-RPC over `stdio`. Never calls `console.log()` anywhere in the codebase. Diagnostic notices are strictly routed to `stderr`.
- Deterministic path traversal & symlink defense: Uses `fs.realpath` on both the base directory and candidate files. Prevents `../` escapes and blocks symlinks pointing outside the allowed logs folder.
- Strict file extension whitelist: Restricted to `.log`, `.txt`, and `.jsonl`.
- Memory safety & streaming: Reads files line-by-line using Node's streaming `createReadStream` + `readline`. Handles multi-MB/GB files without memory exhaustion.
- Bounded output budgets: Enforces a hard output budget (`MAX_OUTPUT_BYTES = 16384`) and bounded lines (`1` to `200`, default `50`) to prevent context flooding.
- Structured error handling (`isError: true`): Returns standardized JSON payloads with discrete error codes:
  - `INVALID_INPUT`
  - `BLOCKED_PATH`
  - `UNSUPPORTED_FILE`
  - `FILE_NOT_FOUND`
  - `INTERNAL_ERROR`

---

## 3. Tool Specifications

### 1. `list_log_files`
Discovers accessible log files inside the allowed logs directory.

Inputs (`.strict()`):
  - `subdir` *(string, optional)*: Relative subdirectory path inside logs directory.

Outputs:
  ```json
  {
    "logsDir": ".",
    "totalFiles": 2,
    "files": [
      {
        "relativePath": "api.log",
        "fileName": "api.log",
        "sizeBytes": 204800,
        "modifiedAt": "2026-11-30T10:00:00.000Z"
      }
    ]
  }
  ```

### 2. `triage_log_file`
Streams a log file, aggregates duplicate error bursts, extracts error signatures, redacts credentials, and returns bounded recent entries.

Inputs (`.strict()`):
  - `filePath` *(string, required)*: Relative path to log file within the allowed logs directory.
  - `severity` *(enum: `"ERROR"` | `"WARN"` | `"ALL"`, default: `"ERROR"`)*: Severity filter.
  - `groupDuplicates` *(boolean, default: `true`)*: Collapses duplicate errors differing only by timestamp, IP, port, UUID, or dynamic ID into single frequency groups.
  - `maxLines` *(number: `1`-`200`, default: `50`)*: Maximum entries to return.
  - `redactSecrets` *(boolean, default: `true`)*: Masks Bearer tokens, API keys (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`), database connection strings, passwords, and emails.

Outputs:
  ```json
  {
    "metadata": {
      "filePath": "api.log",
      "totalLinesScanned": 15000,
      "matchedCount": 450,
      "uniqueGroups": 2,
      "returnedEntries": 50,
      "truncated": false,
      "filterApplied": {
        "severity": "ERROR",
        "groupDuplicates": true,
        "maxLines": 50,
        "redactSecrets": true
      },
      "durationMs": 42
    },
    "errorGroups": [
      {
        "signature": "<TIME> [ERROR] DB_CONN_ERR: Failed to connect to <IP> - reqId: <UUID>",
        "severity": "ERROR",
        "count": 448,
        "firstSeen": "2026-11-30T09:12:00Z",
        "lastSeen": "2026-11-30T10:15:30Z",
        "sample": "2026-11-30T09:12:00Z [ERROR] DB_CONN_ERR: Failed to connect to 10.0.0.1:5432/core (Bearer [REDACTED_BEARER_TOKEN]) - reqId: a1b2c3d4-..."
      }
    ],
    "recentEntries": [...]
  }
  ```

### 3. `search_across_logs`
Searches across all accessible log files in the directory for an error code, trace ID, or pattern.

Inputs (`.strict()`):
  - `query` *(string, 1-500 chars, required)*: Search string or pattern.
  - `severity` *(enum: `"ERROR"` | `"WARN"` | `"ALL"`, default: `"ALL"`)*: Severity level filter.
  - `maxMatches` *(number: `1`-`200`, default: `50`)*: Global match limit across all files.
  - `redactSecrets` *(boolean, default: `true`)*: Credential redaction.

---

## 4. Resource Specifications

### `triage://checklist`
Read-only workflow guide available to MCP clients outlining a deterministic 5-phase root cause analysis process:
1. Safe Discovery (`list_log_files`)
2. High-Severity Clustering (`triage_log_file`)
3. Targeted Search & Correlation (`search_across_logs`)
4. Warning & Pre-Incident Signs
5. Verification & Sanitization

---

## 5. Installation & Execution

### Prerequisites
- Node.js >= 18.0.0 (Tested on Node.js v25.9.0)
- npm >= 9.0.0

### Build from Source
```bash
git clone <repo-url> log-triage-mcp
cd log-triage-mcp
npm install
npm run build
```

---

## 6. MCP Client Configuration

### One-Command Auto-Setup
Automatically wire `log-triage` into all detected AI clients on your machine (Antigravity, Gemini CLI, Claude Desktop, Claude Code, Cursor, Windsurf, VS Code):

```bash
npx @zohairhussain/log-triage-mcp@latest setup --logs-dir ./logs
```

Optional flags:
- `--dry-run`: Preview which config files would be updated without writing.
- `--client <id>`: Target a specific client (`antigravity`, `gemini-cli`, `claude-desktop`, `claude-code`, `cursor`, `windsurf`, `vscode`, `all`).
- `--uninstall`: Remove `log-triage` from detected client configs.

### Manual Configuration (Claude Desktop)
Add this to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "log-triage": {
      "command": "node",
      "args": [
        "/path/to/log-triage-mcp/dist/index.js",
        "--logs-dir",
        "/var/log/my-app"
      ]
    }
  }
}
```

Or when running via `npx` (or linked globally):
```json
{
  "mcpServers": {
    "log-triage": {
      "command": "npx",
      "args": [
        "-y",
        "log-triage-mcp",
        "--logs-dir",
        "./logs"
      ]
    }
  }
}
```

### Environment Variable Alternative
You can also configure the target logs directory using the `LOGS_DIR` environment variable:
```json
{
  "mcpServers": {
    "log-triage": {
      "command": "node",
      "args": ["/path/to/log-triage-mcp/dist/index.js"],
      "env": {
        "LOGS_DIR": "/var/log/my-app"
      }
    }
  }
}
```

---

## 7. Testing & Verification

### Run Unit Tests
```bash
npm test
```
Runs 65 unit tests covering:
1. Path traversal & symlink blocking (`../.env` -> `BLOCKED_PATH`).
2. Duplicate error grouping and `maxLines` / `maxBytes` truncation.
3. Secret redaction (API keys, bearer tokens, DB connection strings, emails).
4. `isError: true` formatting on missing files and invalid inputs.
5. End-to-end tool calls over MCP JSON-RPC protocol.

### Run TypeScript Verification
```bash
npm run typecheck
```

### Test with MCP Inspector
You can test the server interactively using the official Model Context Protocol Inspector:

```bash
npx @modelcontextprotocol/inspector node dist/index.js --logs-dir ./logs
```

---

## 8. License
MIT
