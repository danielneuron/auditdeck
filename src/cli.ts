#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditRepository, buildDemoAuditReport, mergeAuditReports } from "./audit/scanner.js";
import { getPolarConfig } from "./config/polar.js";
import { exportAuditMarkdown, exportFindingsCsv } from "./export/formats.js";
import {
  activatePolarLicense,
  deactivatePolarLicense,
  getLocalLicenseState,
  validatePolarLicense,
} from "./license/polar.js";
import { startMcpStdioServer, writeExclusiveReportFile } from "./mcp/server.js";
import { generateAuditPdf } from "./pdf/audit-pdf.js";
import type { AuditReport } from "./types.js";

function parseArgv(argv: string[]): { command: string; positionals: string[]; flags: Record<string, string | boolean> } {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const t = argv[i];
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      if (eq !== -1) flags[t.slice(2, eq)] = t.slice(eq + 1);
      else {
        const k = t.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("-")) {
          flags[k] = next;
          i += 1;
        } else {
          flags[k] = true;
        }
      }
    } else if (t === "-h") flags.help = true;
    else if (t === "-v") flags.version = true;
    else positionals.push(t);
  }
  return { command: positionals[0] || "help", positionals: positionals.slice(1), flags };
}

function strFlag(flags: Record<string, string | boolean>, k: string): string | undefined {
  const v = flags[k];
  return typeof v === "string" ? v : undefined;
}

function printHelp(): void {
  const { proCheckoutUrl, agencyCheckoutUrl } = getPolarConfig();
  console.log(`AuditDeck v1.2.0 — Local-First Client Codebase Audit & Handover PDF Studio

Usage:
  auditdeck scan [dir] [--json] [--markdown] [--out file] [--demo]
  auditdeck pdf [dir] --client "<Client Name>" [--agency "<Studio>"] [--email "..."] [--title "..."] [--out report.pdf] [--overwrite] [--demo]
  auditdeck export [dir] --format markdown|csv|json [--out file] [--demo]
  auditdeck merge <audit1.json> <audit2.json> [...] [--name "<Portfolio>"] [--out merged.json]
  auditdeck mcp
  auditdeck activate <POLAR_LICENSE_KEY>
  auditdeck deactivate
  auditdeck status

100% local-first & zero runtime dependencies — your source code never leaves your machine.
Solo Pro ($29 one-time, white-label PDF + Roadmap + Jira/Linear CSV): ${proCheckoutUrl}
Agency Team ($69 one-time, 25 machines + multi-repo M&A dossiers): ${agencyCheckoutUrl}`);
}

async function main(): Promise<void> {
  const { command, positionals, flags } = parseArgv(process.argv.slice(2));
  if (flags.version) {
    console.log("auditdeck 1.2.0");
    return;
  }
  if (flags.help || command === "help") {
    printHelp();
    return;
  }

  const demo = Boolean(flags.demo);
  const lic = getLocalLicenseState();

  if (command === "mcp") {
    startMcpStdioServer();
    return;
  }

  if (command === "scan") {
    const target = positionals[0] || process.cwd();
    const report = demo
      ? buildDemoAuditReport()
      : auditRepository(target, { repoName: strFlag(flags, "name") });

    if (flags.json) {
      const out = JSON.stringify(report, null, 2);
      const outFile = strFlag(flags, "out");
      if (outFile) fs.writeFileSync(path.resolve(outFile), out, "utf8");
      else console.log(out);
      return;
    }
    if (flags.markdown) {
      const md = exportAuditMarkdown(report);
      const outFile = strFlag(flags, "out");
      if (outFile) fs.writeFileSync(path.resolve(outFile), md, "utf8");
      else console.log(md);
      return;
    }

    console.log(
      `\nAuditDeck Report ${demo ? "(DEMO) " : ""}[${lic.tier.toUpperCase()}] — ${report.repoName} | Health: ${report.overallScore}/100 (Grade ${report.grade})\n`,
    );
    for (const p of report.pillars) {
      const barLen = Math.round(p.score / 5);
      const bar = "#".repeat(barLen) + "-".repeat(20 - barLen);
      console.log(`  ${p.label.padEnd(34)} [${bar}] ${String(p.score).padStart(3)}/100 (${p.findingsCount} open)`);
    }
    console.log(
      `\nSummary: ${report.summary.critical} Critical, ${report.summary.high} High, ${report.summary.medium} Medium, ${report.summary.low} Low, ${report.summary.passed} Passed`,
    );
    console.log(`Tip: Run \`auditdeck pdf ${demo ? "--demo " : ""}--client "Acme Corp" --out handover.pdf\` to export a boardroom PDF.\n`);
    return;
  }

  if (command === "pdf") {
    const fromJson = strFlag(flags, "from-json");
    const report: AuditReport = fromJson
      ? (JSON.parse(fs.readFileSync(path.resolve(fromJson), "utf8")) as AuditReport)
      : demo
        ? buildDemoAuditReport()
        : auditRepository(positionals[0] || process.cwd(), { repoName: strFlag(flags, "name") });

    const clientName = strFlag(flags, "client") || (demo ? "Acme FinTech Pty Ltd" : "Client");
    const agencyName = strFlag(flags, "agency") || "Independent Engineering Advisory";
    const pdf = generateAuditPdf({
      report,
      agencyName,
      agencyEmail: strFlag(flags, "email"),
      clientName,
      engagementTitle: strFlag(flags, "title"),
      preparedBy: strFlag(flags, "author"),
      isPro: lic.active,
    });
    const repoSlug = report.repoName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "repo";
    const clientSlug = clientName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "client";
    const outPath = writeExclusiveReportFile(
      strFlag(flags, "out"),
      `auditdeck-${repoSlug}-${clientSlug}`,
      "pdf",
      pdf,
      Boolean(flags.overwrite),
    );
    console.log(
      `Generated ${outPath} (${pdf.length} bytes) — ${report.repoName} (${report.overallScore}/100 Grade ${report.grade}) [${lic.tier.toUpperCase()}]`,
    );
    if (!lic.active) {
      console.log(
        `Note: Upgrade to AuditDeck Pro ($29 one-time) for white-label cover, Page 3 30-Day Roadmap & Client Sign-Off: ${getPolarConfig().proCheckoutUrl}`,
      );
    }
    return;
  }

  if (command === "export") {
    const format = (strFlag(flags, "format") || "markdown").toLowerCase();
    if (format === "csv" && !lic.active) {
      console.error(
        `Error: Jira/Linear CSV export requires AuditDeck Pro ($29 one-time): ${getPolarConfig().proCheckoutUrl}`,
      );
      process.exitCode = 1;
      return;
    }
    const report = demo ? buildDemoAuditReport() : auditRepository(positionals[0] || process.cwd());
    const out =
      format === "json"
        ? JSON.stringify(report, null, 2)
        : format === "csv"
          ? exportFindingsCsv(report)
          : exportAuditMarkdown(report);
    const outFile = strFlag(flags, "out");
    if (outFile) {
      fs.writeFileSync(path.resolve(outFile), out, "utf8");
      console.log(`Exported ${format.toUpperCase()} to ${path.resolve(outFile)}`);
    } else {
      process.stdout.write(out);
    }
    return;
  }

  if (command === "merge") {
    if (positionals.length < 1) {
      console.error("Usage: auditdeck merge <audit1.json> <audit2.json> [...] [--name Portfolio] [--out merged.json]");
      process.exitCode = 1;
      return;
    }
    const reports = positionals.map(
      (p) => JSON.parse(fs.readFileSync(path.resolve(p), "utf8")) as AuditReport,
    );
    const merged = mergeAuditReports(reports, strFlag(flags, "name") || "Client Portfolio");
    const outFile = strFlag(flags, "out");
    if (outFile) {
      fs.writeFileSync(path.resolve(outFile), JSON.stringify(merged, null, 2), "utf8");
      console.log(
        `Merged ${reports.length} repo audits -> ${path.resolve(outFile)} (Portfolio Score: ${merged.overallScore}/100 Grade ${merged.grade})`,
      );
    } else {
      console.log(JSON.stringify(merged, null, 2));
    }
    return;
  }

  if (command === "activate") {
    const key = positionals[0];
    if (!key) {
      console.error("Usage: auditdeck activate <POLAR_LICENSE_KEY>");
      process.exitCode = 1;
      return;
    }
    const state = await activatePolarLicense(key);
    console.log(`Activated! Tier: ${state.tier.toUpperCase()} (${state.key})`);
    return;
  }

  if (command === "deactivate") {
    console.log((await deactivatePolarLicense()).message);
    return;
  }

  if (command === "status") {
    console.log(JSON.stringify(await validatePolarLicense(), null, 2));
    return;
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
