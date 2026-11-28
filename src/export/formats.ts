import type { AuditReport } from "../types.js";

function csvCell(raw: string | number | undefined): string {
  const s = String(raw ?? "");
  // Prevent CSV formula injection in Excel / Sheets / Jira import
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function exportFindingsCsv(report: AuditReport): string {
  const header = [
    "Issue ID",
    "Repository",
    "Severity",
    "Pillar",
    "Title",
    "File",
    "Line",
    "Effort",
    "Detail",
    "Remediation",
  ];
  const rows = report.findings
    .filter((f) => f.severity !== "PASS")
    .map((f) =>
      [
        f.id,
        report.repoName,
        f.severity,
        f.pillar,
        f.title,
        f.file ?? "",
        f.line ?? "",
        f.effort,
        f.detail,
        f.remediation,
      ]
        .map(csvCell)
        .join(","),
    );
  return [header.join(","), ...rows].join("\n") + "\n";
}

export function exportAuditMarkdown(report: AuditReport): string {
  const lines: string[] = [
    `# Codebase Audit & Handover Report: \`${report.repoName}\``,
    "",
    `- **Generated:** ${report.generatedAt.slice(0, 10)}`,
    `- **Overall Health Score:** **${report.overallScore} / 100 (Grade ${report.grade})**`,
    `- **Summary:** ${report.summary.critical} Critical · ${report.summary.high} High · ${report.summary.medium} Medium · ${report.summary.low} Low · ${report.summary.passed} Passed`,
    `- **Codebase:** ${report.metrics.sourceFiles} source files (${report.metrics.totalLines.toLocaleString()} LOC) · ${report.metrics.git.totalCommits} commits · Bus Factor ${report.metrics.git.busFactor || "N/A"}`,
    "",
    "## 5-Pillar Scorecard",
    "",
    "| Pillar | Weight | Score | Open Findings |",
    "| :--- | ---: | ---: | ---: |",
    ...report.pillars.map(
      (p) => `| ${p.label} | ${Math.round(p.weight * 100)}% | **${p.score}/100** | ${p.findingsCount} |`,
    ),
    "",
    "## Findings & Remediation",
    "",
    ...report.findings.map(
      (f) =>
        `- **[${f.severity}] ${f.title}**${f.file ? ` (\`${f.file}${f.line ? `:${f.line}` : ""}\`)` : ""}\n  - ${f.detail}\n  - *Remediation (${f.effort}):* ${f.remediation}`,
    ),
    "",
  ];
  return lines.join("\n");
}
