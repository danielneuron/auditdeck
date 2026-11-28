# Launch Drafts for AuditDeck

## 1. Hacker News — Show HN
**Title:** `Show HN: AuditDeck – Local-first CLI & MCP server generating client codebase audit PDFs`
**URL:** `https://github.com/danielneuron/auditdeck`

**Comment:**
Hi HN! When freelance engineers or small dev shops wrap up a client milestone or run a paid codebase audit, generating a clean, structured technical handover PDF (secrets check, lockfile hygiene, CI/tests, Git bus-factor, largest hotspots, prioritized remediation) usually burns 3–5 hours in Notion/Docs.

I built **AuditDeck** (MIT open-core, zero runtime dependencies, zero telemetry):
- Runs 100% locally (`npx github:danielneuron/auditdeck scan .` or `scan --demo`) — client source code and credentials never leave your laptop.
- Audits 5 technical pillars: masked secret & `.env` scan, dependency/lockfile hygiene (Node/Python/Rust/Go), CI/CD & test posture, Git bus-factor & monolithic file hotspots, and handover documentation.
- Built-in native PDF 1.4 generator (no Puppeteer/Chromium) plus a local stdio MCP server published to the Official MCP Registry (`io.github.danielneuron/auditdeck`) so you can ask Claude Code / Cursor / Windsurf to audit a repo and write the client PDF directly.

The core CLI, 5-pillar scanner, Markdown/JSON exports, watermarked 2-page PDF, and MCP server are MIT open-source. Optional one-time Pro ($29) / Agency ($69) keys via Polar.sh unlock white-label branded PDFs, Page 3 (30-Day Remediation Roadmap & Client Sign-Off block), Jira/Linear CSV export, and multi-repo M&A portfolio rollups (`auditdeck merge`).

Would love feedback on additional checks (Docker security, Terraform/IaC, database migration safety) you'd want in v1.1!

---

## 2. Dev.to Technical Article (space >= 24h after PromptBill post)
**Title:** `Building a Zero-Dependency Client Codebase Auditor & Native PDF Generator in TypeScript (CLI + MCP Server)`
- Walk through scanning repos safely without leaking raw secret strings, computing Git bus-factor cleanly with `execFileSync("git", ...)`, writing a 3-page native PDF 1.4 generator without Chromium, and publishing an OCI MCP server to the Official MCP Registry via GitHub Actions OIDC.
- Link cleanly to `https://github.com/danielneuron/auditdeck` and `https://danielneuron.github.io/auditdeck/`.
