# AuditDeck MCP Server — Cline / LLM Installation Guide

AuditDeck is a **100% local-first, zero-dependency** MCP server (`stdio`) that audits Git repositories across 5 technical pillars (Security & Secrets, Dependencies & Supply Chain, Testing/CI, Git Bus-Factor, and Documentation/Handover) and generates client-ready PDF & CSV remediation reports locally without sending source code off-machine.

## Prerequisites

- **Node.js `>= 18`**
- **No API keys or cloud services required** (zero runtime npm dependencies; all secret values are masked locally)

## Cline MCP Settings (`cline_mcp_settings.json`)

Add the following entry under `"mcpServers"`:

```json
{
  "mcpServers": {
    "auditdeck": {
      "command": "npx",
      "args": ["-y", "github:danielneuron/auditdeck", "mcp"],
      "disabled": false,
      "autoApprove": [
        "auditdeck_audit_repo",
        "auditdeck_scan_secrets"
      ]
    }
  }
}
```

### Alternative Global Install

```bash
npm install -g git+https://github.com/danielneuron/auditdeck.git
```

Then configure `"command": "auditdeck"` and `"args": ["mcp"]`.

## Verification Command

Verify the JSON-RPC 2.0 `initialize` + `tools/list` handshake in one shell command:

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cline-verify","version":"1.0"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' | npx -y github:danielneuron/auditdeck mcp
```

## Available MCP Tools (4)

| Tool | Description | Read-Only |
| :--- | :--- | :---: |
| `auditdeck_audit_repo` | Full 5-pillar technical audit (0–100 health scorecard, Grade A–F, findings & metrics) | Yes |
| `auditdeck_scan_secrets` | Scan workspace for committed `.env` files and leaked credentials (masked values) | Yes |
| `auditdeck_generate_pdf` | Generate multi-page native PDF 1.4 Client Codebase Audit & Handover Report | No |
| `auditdeck_export_report` | Export findings as Markdown (Free) or Jira/Linear CSV (Pro/Agency) | No |

## MCP Prompts (2)

- `client-handover-audit` — Audit a client repo and generate a boardroom-ready handover PDF.
- `pre-release-security-check` — Run secret hygiene + quality gate audit before production release.

## Free MIT vs Optional Pro / Agency

All 5-pillar scans, masked secret detection, Markdown reports, GitHub Action, and 2-page PDF reports are MIT open-source and work immediately with **no license key**. Optional Pro (`$29` one-time) / Agency (`$69` one-time) unlocks unwatermarked 3-page PDFs with a 30-day prioritized remediation roadmap, client handover sign-off, Jira CSV export, and portfolio merges via `auditdeck activate <KEY>`.
