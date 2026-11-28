import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { auditRepository, buildDemoAuditReport, scanSecretsInRepo } from "../audit/scanner.js";
import { getPolarConfig } from "../config/polar.js";
import { exportAuditMarkdown, exportFindingsCsv } from "../export/formats.js";
import { getLocalLicenseState } from "../license/polar.js";
import { generateAuditPdf } from "../pdf/audit-pdf.js";

const SERVER_NAME = "auditdeck";
const SERVER_VERSION = "1.0.0";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: "auditdeck_audit_repo",
    description:
      "Run a 100% local 5-pillar technical audit (security/secrets, dependencies/lockfiles, CI/tests, Git bus-factor, documentation/handover) on a local repository directory and return a 0-100 health scorecard and findings.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Local repository directory path (defaults to current working directory)." },
        repoName: { type: "string", description: "Optional repository display name." },
        demo: { type: "boolean", description: "Set true to return a realistic sample audit report." },
      },
    },
  },
  {
    name: "auditdeck_scan_secrets",
    description:
      "Scan a local repository for committed .env files and leaked credentials (AWS, Stripe, GitHub, AI API keys, private keys, DB passwords) with all secret values masked.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Local repository directory path." },
      },
    },
  },
  {
    name: "auditdeck_generate_pdf",
    description:
      "Audit a local repository and generate a boardroom-ready multi-page native PDF 1.4 Client Codebase Audit & Project Handover Report on disk.",
    inputSchema: {
      type: "object",
      required: ["clientName"],
      properties: {
        path: { type: "string", description: "Local repository directory path." },
        clientName: { type: "string", description: "Client or company name on the report cover." },
        agencyName: { type: "string", description: "Your agency or studio name." },
        agencyEmail: { type: "string", description: "Optional agency contact email." },
        engagementTitle: { type: "string", description: "Custom report title." },
        outPath: { type: "string", description: "Output PDF path (defaults to ./auditdeck-<repo>.pdf)." },
        demo: { type: "boolean", description: "Generate PDF from demo audit data." },
      },
    },
  },
  {
    name: "auditdeck_export_report",
    description:
      "Export codebase audit findings as Markdown (Free) or Jira/Linear-ready CSV (Pro/Agency).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Local repository directory path." },
        format: { type: "string", enum: ["markdown", "csv"], description: "Output format (default markdown)." },
        outPath: { type: "string", description: "Optional file path to write output." },
        demo: { type: "boolean", description: "Use demo audit data." },
      },
    },
  },
] as const;

export function handleMcpRequest(req: JsonRpcRequest): JsonRpcResponse | null {
  if (req.id === undefined) return null;
  const id = req.id;

  if (req.method === "initialize") {
    const clientVersion =
      typeof req.params?.protocolVersion === "string"
        ? req.params.protocolVersion
        : "2024-11-05";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: clientVersion,
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      },
    };
  }
  if (req.method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (req.method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };

  if (req.method === "tools/call") {
    const toolName = String(req.params?.name || "");
    const args = (req.params?.arguments as Record<string, unknown> | undefined) ?? {};
    const lic = getLocalLicenseState();
    const polar = getPolarConfig();

    try {
      if (toolName === "auditdeck_audit_repo") {
        const report = args.demo
          ? buildDemoAuditReport()
          : auditRepository(String(args.path || process.cwd()), {
              repoName: typeof args.repoName === "string" ? args.repoName : undefined,
            });
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] },
        };
      }

      if (toolName === "auditdeck_scan_secrets") {
        const findings = scanSecretsInRepo(String(args.path || process.cwd()));
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ count: findings.length, findings }, null, 2) }],
          },
        };
      }

      if (toolName === "auditdeck_generate_pdf") {
        const clientName = String(args.clientName || "").trim();
        if (!clientName) {
          return {
            jsonrpc: "2.0",
            id,
            result: { isError: true, content: [{ type: "text", text: "Missing required argument: clientName" }] },
          };
        }
        const report = args.demo
          ? buildDemoAuditReport()
          : auditRepository(String(args.path || process.cwd()));
        const pdf = generateAuditPdf({
          report,
          agencyName: String(args.agencyName || "Independent Engineering Advisory"),
          agencyEmail: typeof args.agencyEmail === "string" ? args.agencyEmail : undefined,
          clientName,
          engagementTitle: typeof args.engagementTitle === "string" ? args.engagementTitle : undefined,
          isPro: lic.active,
        });
        const outPath = path.resolve(
          typeof args.outPath === "string" && args.outPath.trim()
            ? args.outPath.trim()
            : `auditdeck-${report.repoName}.pdf`,
        );
        fs.writeFileSync(outPath, pdf);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    path: outPath,
                    bytes: pdf.length,
                    repoName: report.repoName,
                    overallScore: report.overallScore,
                    grade: report.grade,
                    tier: lic.tier,
                    whiteLabel: lic.active,
                    ...(lic.active
                      ? {}
                      : {
                          proCheckoutUrl: polar.proCheckoutUrl,
                          agencyCheckoutUrl: polar.agencyCheckoutUrl,
                        }),
                  },
                  null,
                  2,
                ),
              },
            ],
          },
        };
      }

      if (toolName === "auditdeck_export_report") {
        const format = String(args.format || "markdown").toLowerCase();
        if (format === "csv" && !lic.active) {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [
                {
                  type: "text",
                  text: `Jira/Linear CSV export requires AuditDeck Pro ($29 one-time: ${polar.proCheckoutUrl}) or Agency ($69 one-time: ${polar.agencyCheckoutUrl}).`,
                },
              ],
            },
          };
        }
        const report = args.demo
          ? buildDemoAuditReport()
          : auditRepository(String(args.path || process.cwd()));
        const output = format === "csv" ? exportFindingsCsv(report) : exportAuditMarkdown(report);
        if (typeof args.outPath === "string" && args.outPath.trim()) {
          const outPath = path.resolve(args.outPath.trim());
          fs.writeFileSync(outPath, output, "utf8");
          return {
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: JSON.stringify({ path: outPath, format, bytes: output.length }) }] },
          };
        }
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: output }] },
        };
      }

      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }] },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
}

export function startMcpStdioServer(): void {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`);
      return;
    }
    const resp = handleMcpRequest(parsed);
    if (resp) process.stdout.write(`${JSON.stringify(resp)}\n`);
  });
}
