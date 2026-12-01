import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export const TRIAGE_CHECKLIST_URI = "triage://checklist";

export const TRIAGE_CHECKLIST_CONTENT = `# Deterministic Log Triage & Root Cause Analysis Guide

This read-only resource provides a standardized, safe debugging workflow for AI agents and developers triaging logs.

## Phase 1: Safe Discovery
1. **Identify Available Logs**: Call \`list_log_files\` to discover available log files, their sizes, and recent modification times.
2. **Select Target Log**: Focus on the most recently modified service log or the relevant component log.

## Phase 2: High-Severity Clustering
1. **Filter & Group Top Errors**:
   - Call \`triage_log_file\` with \`severity: "ERROR"\` and \`groupDuplicates: true\`.
   - Review the top clustered \`errorGroups\` sorted by frequency.
   - Note the \`firstSeen\` and \`lastSeen\` timestamps to establish when the incident began.
2. **Analyze Failure Signatures**:
   - Compare grouped exception signatures against recent deployments, schema migrations, or downstream service outages.

## Phase 3: Targeted Search & Correlation
1. **Extract Correlation IDs**:
   - Note any Request ID, Trace ID, User ID, or IP address from the sample messages.
2. **Search Across Microservices / Components**:
   - Call \`search_across_logs\` with the specific error signature or Trace ID across all logs.
   - Trace the error propagation path from upstream edge/gateway down to database or background workers.

## Phase 4: Warning & Pre-Incident Signs
1. **Inspect Preceding Warnings**:
   - Call \`triage_log_file\` with \`severity: "WARN"\` around the incident onset window.
   - Look for circuit-breaker trips, connection pool saturations, rate limits, or retry storms.

## Phase 5: Verification & Safety
1. **Sanitization**: Ensure \`redactSecrets: true\` is preserved to prevent API keys, database credentials, or PII from entering the context.
2. **Remediation**: Apply fix and verify in subsequent log triage runs that error groups drop to 0.
`;

export function registerTriageGuideResource(server: McpServer): void {
  server.resource(
    "triage-checklist",
    TRIAGE_CHECKLIST_URI,
    {
      mimeType: "text/markdown",
      description: "Deterministic triage and root-cause analysis debugging workflow for MCP clients"
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "text/markdown",
          text: TRIAGE_CHECKLIST_CONTENT
        }
      ]
    })
  );
}
