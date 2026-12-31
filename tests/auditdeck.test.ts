import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  activatePolarLicense,
  auditRepository,
  buildDemoAuditReport,
  deactivatePolarLicense,
  exportAuditMarkdown,
  exportFindingsCsv,
  generateAuditPdf,
  getLocalLicenseState,
  handleMcpRequest,
  mergeAuditReports,
  scanSecretsDetailed,
  scanSecretsInRepo,
  validatePolarLicense,
} from "../src/index.js";

function withTempHome<T>(fn: (tmpDir: string) => Promise<T> | T): Promise<T> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "auditdeck-test-"));
  const prevHome = process.env.AUDITDECK_HOME;
  const prevOrg = process.env.AUDITDECK_POLAR_ORG_ID;
  process.env.AUDITDECK_HOME = tmpDir;
  process.env.AUDITDECK_POLAR_ORG_ID = "org-test-uuid-9999";
  return Promise.resolve()
    .then(() => fn(tmpDir))
    .finally(() => {
      if (prevHome === undefined) delete process.env.AUDITDECK_HOME;
      else process.env.AUDITDECK_HOME = prevHome;
      if (prevOrg === undefined) delete process.env.AUDITDECK_POLAR_ORG_ID;
      else process.env.AUDITDECK_POLAR_ORG_ID = prevOrg;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });
}

test("auditRepository detects masked secrets, missing lockfile/CI/tests and scores accurately", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auditdeck-vuln-"));
  try {
    fs.writeFileSync(path.join(dir, ".env"), "SECRET=123\n");
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "client-app", dependencies: { lodash: "*" } }),
    );
    fs.writeFileSync(path.join(dir, "tsconfig.json"), JSON.stringify({ compilerOptions: {} }));
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    // Construct synthetic test key dynamically so static repo scanners don't flag test fixtures
    const fakeAws = "AKIA" + "IOSFODNN7REALKEY";
    fs.writeFileSync(path.join(dir, "src", "config.ts"), `export const k = "${fakeAws}";\n`);

    const report = auditRepository(dir, { repoName: "risky-app" });
    assert.equal(report.repoName, "risky-app");
    assert.ok(report.summary.critical >= 1);
    assert.ok(report.summary.high >= 3); // .env, wildcard dep, missing lockfile, no CI, no tests, no README
    assert.ok(report.overallScore < 65);
    // Ensure raw secret is NEVER exposed in findings detail
    const sec = report.findings.find((f) => f.id === "SEC-AWS-KEY");
    assert.ok(sec);
    assert.ok(!sec.detail.includes(fakeAws));
    assert.ok(sec.detail.includes("***"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("auditRepository awards high grade to clean, well-configured repo", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auditdeck-clean-"));
  try {
    fs.writeFileSync(path.join(dir, ".gitignore"), "node_modules/\n.env\n.env.local\n");
    fs.writeFileSync(path.join(dir, "LICENSE"), "MIT License\n");
    fs.writeFileSync(path.join(dir, "README.md"), "# Clean Service\n\n" + "Detailed setup instructions and architecture notes. ".repeat(12));
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "clean-svc", engines: { node: ">=20.0.0" }, dependencies: { zod: "^3.24.0" } }),
    );
    fs.writeFileSync(path.join(dir, "package-lock.json"), "{}");
    fs.writeFileSync(path.join(dir, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true } }));
    fs.mkdirSync(path.join(dir, ".github", "workflows"), { recursive: true });
    fs.writeFileSync(path.join(dir, ".github", "workflows", "ci.yml"), "name: CI\n");
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.mkdirSync(path.join(dir, "tests"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "index.ts"), "export const ok = true;\n");
    fs.writeFileSync(path.join(dir, "tests", "index.test.ts"), "import { ok } from '../src/index.js';\n");

    const secrets = scanSecretsInRepo(dir);
    assert.equal(secrets.length, 0);

    const report = auditRepository(dir, { repoName: "clean-svc" });
    assert.equal(report.summary.critical, 0);
    assert.equal(report.summary.high, 0);
    assert.ok(report.overallScore >= 85);
    assert.equal(report.grade, "A");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("generateAuditPdf enforces Free 2-page watermark vs Pro 3-page white-label + Roadmap + Sign-Off", () => {
  const demo = buildDemoAuditReport();
  const freePdf = generateAuditPdf({
    report: demo,
    agencyName: "NorthStar Advisory",
    clientName: "Acme FinTech Pty Ltd",
    isPro: false,
  }).toString("latin1");
  assert.ok(freePdf.startsWith("%PDF-1.4"));
  assert.ok(freePdf.trimEnd().endsWith("%%EOF"));
  assert.ok(freePdf.includes("/Count 2"));
  assert.ok(freePdf.includes("Generated with AuditDeck Free"));
  assert.ok(!freePdf.includes("30-DAY REMEDIATION ROADMAP"));

  const proPdf = generateAuditPdf({
    report: demo,
    agencyName: "NorthStar Advisory",
    agencyEmail: "audit@northstar.example",
    clientName: "Acme FinTech Pty Ltd",
    isPro: true,
  }).toString("latin1");
  assert.ok(proPdf.startsWith("%PDF-1.4"));
  assert.ok(proPdf.trimEnd().endsWith("%%EOF"));
  assert.ok(proPdf.includes("/Count 3"));
  assert.ok(!proPdf.includes("Generated with AuditDeck Free"));
  assert.ok(proPdf.includes("30-DAY REMEDIATION ROADMAP"));
  assert.ok(proPdf.includes("PROJECT HANDOVER ACKNOWLEDGMENT"));
});

test("mergeAuditReports, Markdown, and formula-safe CSV export work cleanly", () => {
  const r1 = buildDemoAuditReport();
  const r2 = { ...buildDemoAuditReport(), repoName: "=CMD|calc" };
  const merged = mergeAuditReports([r1, r2], "Acme M&A Portfolio");
  assert.equal(merged.includedRepos?.length, 2);
  assert.equal(merged.findings.length, r1.findings.length * 2);

  const md = exportAuditMarkdown(merged);
  assert.ok(md.includes("# Codebase Audit & Handover Report: `Acme M&A Portfolio`"));
  assert.ok(md.includes("## 5-Pillar Scorecard"));

  const csv = exportFindingsCsv(r2);
  assert.ok(csv.startsWith("Issue ID,Repository,Severity,Pillar"));
  assert.ok(csv.includes("'=CMD|calc"));
});

test("Polar.sh License Key activate, validate, offline grace & deactivate lifecycle", async () => {
  await withTempHome(async () => {
    assert.equal(getLocalLicenseState().active, false);
    const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const target = String(url);
      const body = JSON.parse(String(init?.body || "{}"));
      if (target.endsWith("/license-keys/activate")) {
        assert.equal(body.key, "ADECK-TEST-1234-5678");
        return new Response(
          JSON.stringify({
            id: "act-1",
            license_key: { status: "granted", expires_at: null, customer: { email: "cto@agency.example" } },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (target.endsWith("/license-keys/validate")) {
        return new Response(JSON.stringify({ status: "granted", expires_at: null }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (target.endsWith("/license-keys/deactivate")) {
        return new Response(null, { status: 204 });
      }
      return new Response("Not found", { status: 404 });
    }) as typeof fetch;

    const act = await activatePolarLicense("ADECK-TEST-1234-5678", { fetchImpl: mockFetch });
    assert.equal(act.active, true);
    assert.equal(act.customerEmail, "cto@agency.example");

    const offline = await validatePolarLicense({
      fetchImpl: (async () => {
        throw new Error("offline");
      }) as typeof fetch,
    });
    assert.equal(offline.active, true);

    const deact = await deactivatePolarLicense({ fetchImpl: mockFetch });
    assert.equal(deact.deactivatedRemote, true);
    assert.equal(getLocalLicenseState().active, false);
  });
});

test("MCP JSON-RPC server initializes, lists 4 tools, runs demo audit & generates PDF", async () => {
  await withTempHome((tmpDir) => {
    const init = handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26" },
    });
    assert.ok(init?.result);
    assert.ok(typeof (init.result as { instructions?: string }).instructions === "string");
    const prompts = handleMcpRequest({ jsonrpc: "2.0", id: 10, method: "prompts/list" });
    assert.equal((prompts?.result as { prompts: unknown[] }).prompts.length, 2);
    const promptGet = handleMcpRequest({
      jsonrpc: "2.0",
      id: 11,
      method: "prompts/get",
      params: { name: "client-handover-audit", arguments: { clientName: "Acme Corp" } },
    });
    assert.ok((promptGet?.result as { messages: unknown[] }).messages.length >= 1);
    assert.equal(handleMcpRequest({ jsonrpc: "2.0", method: "notifications/initialized" }), null);

    const listed = handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal((listed?.result as { tools: unknown[] }).tools.length, 4);

    const outPdf = path.join(tmpDir, "handover.pdf");
    const pdfCall = handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "auditdeck_generate_pdf",
        arguments: { clientName: "Acme Corp", agencyName: "Studio", outPath: outPdf, demo: true },
      },
    });
    const meta = JSON.parse(
      (pdfCall?.result as { content: Array<{ text: string }> }).content[0].text,
    ) as { path: string; overallScore: number };
    assert.equal(meta.path, outPdf);
    assert.equal(meta.overallScore, 81);
    assert.ok(fs.readFileSync(outPdf).toString("latin1").startsWith("%PDF-1.4"));

    // CSV gated on Free tier
    const csvCall = handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "auditdeck_export_report", arguments: { format: "csv", demo: true } },
    });
    assert.equal((csvCall?.result as { isError?: boolean }).isError, true);
  });
});

test("truncated scan reports partial coverage, emits SEC-INCOMPLETE-SCAN, and omits PASS secret finding", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auditdeck-trunc-"));
  try {
    for (let i = 1; i <= 6; i += 1) {
      fs.writeFileSync(path.join(dir, `file-${i}.ts`), `export const n${i} = ${i};\n`, "utf8");
    }
    const report = auditRepository(dir, { repoName: "big-repo", maxFiles: 3 });
    assert.ok(report.coverage);
    assert.equal(report.coverage.truncated, true);
    assert.equal(report.coverage.complete, false);
    assert.equal(report.coverage.filesVisited, 3);
    assert.equal(report.coverage.maxFiles, 3);
    assert.ok(report.findings.some((f) => f.id === "SEC-INCOMPLETE-SCAN" && f.severity === "HIGH"));
    assert.ok(!report.findings.some((f) => f.id === "SEC-NO-LEAKED-SECRETS"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scanSecretsDetailed throws on nonexistent directory and MCP auditdeck_scan_secrets returns isError", () => {
  const missing = path.join(os.tmpdir(), `auditdeck-missing-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  assert.throws(() => scanSecretsDetailed(missing), /Target directory does not exist/);

  const resp = handleMcpRequest({
    jsonrpc: "2.0",
    id: 21,
    method: "tools/call",
    params: { name: "auditdeck_scan_secrets", arguments: { path: missing } },
  });
  assert.equal((resp?.result as { isError?: boolean }).isError, true);
});

test("auditdeck_generate_pdf writes unique files when outPath is omitted for two repos sharing the same basename", async () => {
  await withTempHome((tmpDir) => {
    const prevCwd = process.cwd();
    const outDir = path.join(tmpDir, "exports");
    const repoA = path.join(tmpDir, "acme", "web");
    const repoB = path.join(tmpDir, "beta", "web");
    fs.mkdirSync(outDir, { recursive: true });
    fs.mkdirSync(repoA, { recursive: true });
    fs.mkdirSync(repoB, { recursive: true });
    fs.writeFileSync(path.join(repoA, "index.ts"), "export const a = 1;\n", "utf8");
    fs.writeFileSync(path.join(repoB, "index.ts"), "export const b = 2;\n", "utf8");

    try {
      process.chdir(outDir);
      const r1 = handleMcpRequest({
        jsonrpc: "2.0",
        id: 31,
        method: "tools/call",
        params: { name: "auditdeck_generate_pdf", arguments: { path: repoA, clientName: "Client One" } },
      });
      const r2 = handleMcpRequest({
        jsonrpc: "2.0",
        id: 32,
        method: "tools/call",
        params: { name: "auditdeck_generate_pdf", arguments: { path: repoB, clientName: "Client One" } },
      });
      const m1 = JSON.parse((r1?.result as { content: Array<{ text: string }> }).content[0].text) as {
        path: string;
        coverage?: { complete: boolean };
      };
      const m2 = JSON.parse((r2?.result as { content: Array<{ text: string }> }).content[0].text) as {
        path: string;
        coverage?: { complete: boolean };
      };
      assert.notEqual(m1.path, m2.path);
      assert.equal(fs.existsSync(m1.path), true);
      assert.equal(fs.existsSync(m2.path), true);
      assert.ok(fs.readFileSync(m1.path).toString("latin1").startsWith("%PDF-1.4"));
      assert.ok(fs.readFileSync(m2.path).toString("latin1").startsWith("%PDF-1.4"));
      assert.equal(m1.coverage?.complete, true);
    } finally {
      process.chdir(prevCwd);
    }
  });
});

test("auditdeck_generate_pdf rejects explicit outPath collision unless overwrite=true", async () => {
  await withTempHome((tmpDir) => {
    const outPdf = path.join(tmpDir, "existing.pdf");
    fs.writeFileSync(outPdf, "existing-content", "utf8");

    const blocked = handleMcpRequest({
      jsonrpc: "2.0",
      id: 41,
      method: "tools/call",
      params: {
        name: "auditdeck_generate_pdf",
        arguments: { clientName: "Acme Corp", outPath: outPdf, demo: true },
      },
    });
    assert.equal((blocked?.result as { isError?: boolean }).isError, true);
    assert.equal(fs.readFileSync(outPdf, "utf8"), "existing-content");

    const allowed = handleMcpRequest({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: {
        name: "auditdeck_generate_pdf",
        arguments: { clientName: "Acme Corp", outPath: outPdf, overwrite: true, demo: true },
      },
    });
    assert.equal((allowed?.result as { isError?: boolean }).isError, undefined);
    assert.ok(fs.readFileSync(outPdf).toString("latin1").startsWith("%PDF-1.4"));
  });
});
