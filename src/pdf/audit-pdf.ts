import type { PdfReportOptions, Severity } from "../types.js";

function sanitizePdfText(input: string): string {
  return input
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2192/g, "->")
    .replace(/\u2022/g, "*")
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapText(text: string, maxChars: number): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    if (!cur) cur = w;
    else if (cur.length + 1 + w.length <= maxChars) cur += ` ${w}`;
    else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines.length ? lines : [""];
}

function severityColor(sev: Severity): [number, number, number] {
  switch (sev) {
    case "CRITICAL":
      return [0.75, 0.12, 0.16];
    case "HIGH":
      return [0.85, 0.34, 0.08];
    case "MEDIUM":
      return [0.72, 0.52, 0.04];
    case "LOW":
      return [0.18, 0.42, 0.78];
    case "PASS":
      return [0.09, 0.55, 0.28];
  }
}

function scoreColor(score: number): [number, number, number] {
  if (score >= 85) return [0.09, 0.55, 0.28];
  if (score >= 70) return [0.09, 0.36, 0.83];
  if (score >= 55) return [0.78, 0.48, 0.05];
  return [0.75, 0.12, 0.16];
}

class PageCanvas {
  private ops: string[] = [];
  rect(x: number, y: number, w: number, h: number, rgb: [number, number, number]): void {
    this.ops.push(`${rgb[0].toFixed(3)} ${rgb[1].toFixed(3)} ${rgb[2].toFixed(3)} rg`);
    this.ops.push(`${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f`);
  }
  strokeRect(x: number, y: number, w: number, h: number, rgb: [number, number, number], lw = 0.8): void {
    this.ops.push(`${lw.toFixed(2)} w`);
    this.ops.push(`${rgb[0].toFixed(3)} ${rgb[1].toFixed(3)} ${rgb[2].toFixed(3)} RG`);
    this.ops.push(`${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re S`);
  }
  line(x1: number, y1: number, x2: number, y2: number, rgb: [number, number, number], lw = 0.7): void {
    this.ops.push(`${lw.toFixed(2)} w`);
    this.ops.push(`${rgb[0].toFixed(3)} ${rgb[1].toFixed(3)} ${rgb[2].toFixed(3)} RG`);
    this.ops.push(`${x1.toFixed(2)} ${y1.toFixed(2)} m ${x2.toFixed(2)} ${y2.toFixed(2)} l S`);
  }
  text(
    str: string,
    x: number,
    y: number,
    size: number,
    opts?: { bold?: boolean; rgb?: [number, number, number] },
  ): void {
    const rgb = opts?.rgb ?? [0.09, 0.12, 0.18];
    const font = opts?.bold ? "/F2" : "/F1";
    this.ops.push("BT");
    this.ops.push(`${rgb[0].toFixed(3)} ${rgb[1].toFixed(3)} ${rgb[2].toFixed(3)} rg`);
    this.ops.push(`${font} ${size} Tf`);
    this.ops.push(`${x.toFixed(2)} ${y.toFixed(2)} Td`);
    this.ops.push(`(${sanitizePdfText(str)}) Tj`);
    this.ops.push("ET");
  }
  build(): string {
    return this.ops.join("\n");
  }
}

/**
 * Generates a zero-dependency native PDF 1.4 Client Codebase Audit & Handover Report.
 * - Page 1: Executive Scorecard & 5-Pillar Health Breakdown
 * - Page 2: Detailed Findings & Risk Register
 * - Page 3 (Pro/Agency): 30-Day Prioritized Remediation Roadmap & Client Sign-Off
 */
export function generateAuditPdf(opts: PdfReportOptions): Buffer {
  const { report, agencyName, agencyEmail, clientName, engagementTitle, preparedBy, isPro } = opts;
  const pages: string[] = [];

  const drawFooter = (p: PageCanvas, pageNum: number, totalPages: number) => {
    p.line(48, 52, 564, 52, [0.84, 0.88, 0.93], 0.6);
    if (!isPro) {
      p.text(
        "Generated with AuditDeck Free — Upgrade to Pro ($29 one-time) to remove watermark & unlock Roadmap + Sign-Off",
        48,
        36,
        7.5,
        { rgb: [0.55, 0.25, 0.12] },
      );
    } else {
      p.text(
        `${agencyName}${agencyEmail ? ` | ${agencyEmail}` : ""} — Confidential Client Technical Audit`,
        48,
        36,
        8,
        { rgb: [0.42, 0.48, 0.56] },
      );
    }
    p.text(`Page ${pageNum} of ${totalPages}`, 516, 36, 8, { rgb: [0.42, 0.48, 0.56] });
  };

  const totalPages = isPro ? 3 : 2;

  // --- PAGE 1: Executive Cover & Scorecard ---
  const p1 = new PageCanvas();
  // Dark Navy Header Band
  p1.rect(0, 676, 612, 116, [0.06, 0.11, 0.22]);
  p1.rect(0, 672, 612, 4, [0.09, 0.36, 0.83]);
  p1.text(agencyName.toUpperCase(), 48, 756, 11, { bold: true, rgb: [0.58, 0.77, 0.99] });
  p1.text(engagementTitle || "CODEBASE AUDIT & HANDOVER REPORT", 48, 728, 20, {
    bold: true,
    rgb: [1, 1, 1],
  });
  p1.text(
    `Prepared for ${clientName}  *  Repository: ${report.repoName}  *  Date: ${report.generatedAt.slice(0, 10)}`,
    48,
    702,
    10,
    { rgb: [0.82, 0.88, 0.96] },
  );

  // Executive Score Hero Box
  const scRgb = scoreColor(report.overallScore);
  p1.rect(48, 560, 165, 92, [0.96, 0.98, 1.0]);
  p1.strokeRect(48, 560, 165, 92, scRgb, 1.5);
  p1.text("OVERALL HEALTH", 64, 632, 9, { bold: true, rgb: [0.35, 0.42, 0.52] });
  p1.text(`${report.overallScore} / 100`, 64, 594, 28, { bold: true, rgb: scRgb });
  p1.text(`Grade ${report.grade}`, 64, 572, 12, { bold: true, rgb: scRgb });

  // KPI Summary Cards
  const kpis: Array<[string, string, string]> = [
    ["CRITICAL / HIGH", `${report.summary.critical} / ${report.summary.high}`, "Action items"],
    ["CODEBASE SIZE", `${report.metrics.sourceFiles} files`, `${report.metrics.totalLines.toLocaleString()} LOC`],
    ["GIT BUS FACTOR", `${report.metrics.git.busFactor || "N/A"}`, `${report.metrics.git.totalCommits} commits`],
    ["CI & TESTS", report.metrics.hasCi ? "CI Active" : "No CI", `${report.metrics.testFileCount} test files`],
  ];
  kpis.forEach(([label, val, sub], idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const x = 228 + col * 172;
    const y = 610 - row * 50;
    p1.rect(x, y, 160, 42, [0.98, 0.98, 0.99]);
    p1.strokeRect(x, y, 160, 42, [0.85, 0.89, 0.94], 0.8);
    p1.text(label, x + 10, y + 29, 7.5, { bold: true, rgb: [0.42, 0.48, 0.56] });
    p1.text(val, x + 10, y + 14, 11, { bold: true, rgb: [0.09, 0.12, 0.18] });
    p1.text(sub, x + 86, y + 14, 8, { rgb: [0.42, 0.48, 0.56] });
  });

  // 5-Pillar Scorecard Bars
  p1.text("5-PILLAR TECHNICAL SCORECARD", 48, 526, 12, { bold: true, rgb: [0.09, 0.12, 0.18] });
  p1.line(48, 518, 564, 518, [0.85, 0.89, 0.94], 0.8);

  let py = 492;
  for (const pillar of report.pillars) {
    const rgb = scoreColor(pillar.score);
    p1.text(`${pillar.label} (${Math.round(pillar.weight * 100)}%)`, 48, py, 10, { bold: true });
    p1.text(`${pillar.score}/100`, 520, py, 10, { bold: true, rgb });
    // Bar track
    p1.rect(48, py - 14, 516, 8, [0.92, 0.94, 0.97]);
    p1.rect(48, py - 14, Math.max(4, (516 * pillar.score) / 100), 8, rgb);
    py -= 42;
  }

  // Repository Inventory Box
  p1.text("REPOSITORY & STACK PROFILE", 48, 260, 12, { bold: true });
  p1.line(48, 252, 564, 252, [0.85, 0.89, 0.94], 0.8);
  const ecoStr = report.metrics.ecosystems.length ? report.metrics.ecosystems.join(", ") : "General / Multi-language";
  const invLines = [
    `Ecosystems Detected: ${ecoStr}   |   Lockfile: ${report.metrics.hasLockfile ? "Committed" : "Missing"}   |   Docker: ${report.metrics.hasDocker ? "Yes" : "No"}`,
    `Dependencies: ${report.metrics.dependencyCount} runtime, ${report.metrics.devDependencyCount} dev   |   License File: ${report.metrics.hasLicense ? "Present" : "Missing"}`,
    `Git Contributors: ${report.metrics.git.contributors}   |   Top Author Share: ${report.metrics.git.topAuthorSharePct}%   |   90d Commits: ${report.metrics.git.commitsLast90d}`,
    `Largest Source Files: ${
      report.metrics.largestFiles.length
        ? report.metrics.largestFiles.slice(0, 3).map((f) => `${f.path} (${f.lines} LOC)`).join(", ")
        : "N/A"
    }`,
  ];
  let iy = 232;
  for (const l of invLines) {
    for (const w of wrapText(l, 96)) {
      p1.text(w, 48, iy, 9, { rgb: [0.22, 0.28, 0.36] });
      iy -= 14;
    }
    iy -= 4;
  }

  if (preparedBy) {
    p1.text(`Prepared by: ${preparedBy}`, 48, 72, 9, { rgb: [0.35, 0.42, 0.52] });
  }
  drawFooter(p1, 1, totalPages);
  pages.push(p1.build());

  // --- PAGE 2: Findings & Risk Register ---
  const p2 = new PageCanvas();
  p2.rect(0, 738, 612, 54, [0.06, 0.11, 0.22]);
  p2.text("DETAILED FINDINGS & RISK REGISTER", 48, 758, 15, { bold: true, rgb: [1, 1, 1] });
  p2.text(`${report.repoName}  *  ${report.findings.length} checks evaluated`, 400, 760, 9, {
    rgb: [0.8, 0.86, 0.95],
  });

  let fy = 708;
  for (const f of report.findings) {
    if (fy < 88) break;
    const rgb = severityColor(f.severity);
    p2.rect(48, fy - 4, 62, 15, rgb);
    p2.text(f.severity, 54, fy, 8, { bold: true, rgb: [1, 1, 1] });
    p2.text(f.title.slice(0, 78), 118, fy, 10, { bold: true, rgb: [0.09, 0.12, 0.18] });
    fy -= 15;
    for (const dLine of wrapText(f.detail, 94).slice(0, 2)) {
      p2.text(dLine, 118, fy, 8.5, { rgb: [0.3, 0.36, 0.44] });
      fy -= 12;
    }
    if (f.severity !== "PASS") {
      for (const rLine of wrapText(`Action (${f.effort}): ${f.remediation}`, 94).slice(0, 2)) {
        p2.text(rLine, 118, fy, 8.5, { rgb: [0.09, 0.36, 0.83] });
        fy -= 12;
      }
    }
    p2.line(48, fy + 4, 564, fy + 4, [0.91, 0.93, 0.96], 0.5);
    fy -= 10;
  }

  drawFooter(p2, 2, totalPages);
  pages.push(p2.build());

  // --- PAGE 3 (Pro/Agency Only): 30-Day Remediation Roadmap & Handover Sign-Off ---
  if (isPro) {
    const p3 = new PageCanvas();
    p3.rect(0, 738, 612, 54, [0.06, 0.11, 0.22]);
    p3.text("30-DAY REMEDIATION ROADMAP & HANDOVER SIGN-OFF", 48, 758, 14, {
      bold: true,
      rgb: [1, 1, 1],
    });

    const actionable = report.findings.filter((f) => f.severity !== "PASS");
    const phases: Array<[string, typeof actionable]> = [
      ["PHASE 1 — IMMEDIATE (DAYS 1-3): CRITICAL & HIGH RISKS", actionable.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")],
      ["PHASE 2 — STABILIZATION (DAYS 4-14): MEDIUM RISKS", actionable.filter((f) => f.severity === "MEDIUM")],
      ["PHASE 3 — HARDENING (DAYS 15-30): LOW RISKS & HYGIENE", actionable.filter((f) => f.severity === "LOW")],
    ];

    let ry = 706;
    for (const [heading, items] of phases) {
      p3.text(heading, 48, ry, 10.5, { bold: true, rgb: [0.09, 0.36, 0.83] });
      p3.line(48, ry - 5, 564, ry - 5, [0.85, 0.89, 0.94], 0.7);
      ry -= 20;
      if (items.length === 0) {
        p3.text("No open items in this phase — posture verified.", 56, ry, 9, { rgb: [0.09, 0.55, 0.28] });
        ry -= 22;
      } else {
        for (const it of items.slice(0, 5)) {
          p3.text(`[ ] [${it.severity}] ${it.title.slice(0, 62)} (${it.effort})`, 56, ry, 9, { bold: true });
          ry -= 13;
          for (const rl of wrapText(it.remediation, 96).slice(0, 2)) {
            p3.text(rl, 70, ry, 8.5, { rgb: [0.3, 0.36, 0.44] });
            ry -= 12;
          }
          ry -= 4;
        }
        ry -= 8;
      }
    }

    // Handover Sign-Off Box
    const sy = 96;
    p3.rect(48, sy, 516, 118, [0.97, 0.98, 1.0]);
    p3.strokeRect(48, sy, 516, 118, [0.78, 0.84, 0.92], 1);
    p3.text("PROJECT HANDOVER ACKNOWLEDGMENT", 64, sy + 96, 10, { bold: true });
    p3.text(
      `This technical audit confirms codebase posture for ${report.repoName} (Health Score: ${report.overallScore}/100, Grade ${report.grade}).`,
      64,
      sy + 78,
      8.5,
      { rgb: [0.3, 0.36, 0.44] },
    );
    p3.line(64, sy + 34, 268, sy + 34, [0.45, 0.52, 0.62], 0.8);
    p3.text(`Engineering Lead (${agencyName})`, 64, sy + 20, 8, { rgb: [0.42, 0.48, 0.56] });
    p3.line(316, sy + 34, 540, sy + 34, [0.45, 0.52, 0.62], 0.8);
    p3.text(`Client Acceptance (${clientName})`, 316, sy + 20, 8, { rgb: [0.42, 0.48, 0.56] });

    drawFooter(p3, 3, totalPages);
    pages.push(p3.build());
  }

  // Assemble valid PDF 1.4 binary
  // Objects: 1=Catalog, 2=Pages, 3=Helvetica, 4=Helvetica-Bold, then pairs of (Page, ContentStream)
  const objects: string[] = [];
  const pageObjNums: number[] = [];
  let nextId = 5;
  for (let i = 0; i < pages.length; i += 1) {
    pageObjNums.push(nextId);
    nextId += 2;
  }

  objects.push(`1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj`);
  objects.push(
    `2 0 obj\n<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(" ")}] /Count ${pages.length} >>\nendobj`,
  );
  objects.push(`3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj`);
  objects.push(`4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj`);

  pages.forEach((stream, idx) => {
    const pageId = pageObjNums[idx];
    const contentId = pageId + 1;
    const len = Buffer.byteLength(stream, "latin1");
    objects.push(
      `${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>\nendobj`,
    );
    objects.push(
      `${contentId} 0 obj\n<< /Length ${len} >>\nstream\n${stream}\nendstream\nendobj`,
    );
  });

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, "latin1"));
    pdf += `${obj}\n`;
  }
  const xrefPos = Buffer.byteLength(pdf, "latin1");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, "latin1");
}
