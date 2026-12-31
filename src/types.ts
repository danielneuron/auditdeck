export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "PASS";

export type PillarId =
  | "security"
  | "dependencies"
  | "testing_ci"
  | "git_health"
  | "documentation";

export interface AuditFinding {
  id: string;
  pillar: PillarId;
  severity: Severity;
  title: string;
  detail: string;
  file?: string;
  line?: number;
  remediation: string;
  effort: "Quick Win (<1h)" | "Half Day" | "1-2 Days" | "Ongoing";
}

export interface PillarScore {
  id: PillarId;
  label: string;
  score: number; // 0..100
  weight: number; // 0..1
  findingsCount: number;
  criticalOrHigh: number;
}

export interface RepoMetrics {
  totalFiles: number;
  sourceFiles: number;
  totalLines: number;
  largestFiles: Array<{ path: string; lines: number }>;
  ecosystems: string[];
  dependencyCount: number;
  devDependencyCount: number;
  hasLockfile: boolean;
  hasCi: boolean;
  hasTests: boolean;
  testFileCount: number;
  hasDocker: boolean;
  hasLicense: boolean;
  git: {
    isGitRepo: boolean;
    totalCommits: number;
    commitsLast90d: number;
    contributors: number;
    topAuthorSharePct: number;
    busFactor: number;
    defaultBranch?: string;
    latestCommitDate?: string;
  };
}

export interface ScanCoverage {
  complete: boolean;
  filesVisited: number;
  maxFiles: number;
  truncated: boolean;
  unreadableDirs: number;
  unreadableFiles: number;
}

export interface AuditReport {
  schemaVersion: "1.0";
  generatedAt: string;
  isDemo: boolean;
  repoName: string;
  targetPath: string;
  overallScore: number; // 0..100
  grade: "A" | "B" | "C" | "D" | "F";
  pillars: PillarScore[];
  metrics: RepoMetrics;
  findings: AuditFinding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    passed: number;
  };
  coverage?: ScanCoverage;
  includedRepos?: string[];
}

export interface PdfReportOptions {
  report: AuditReport;
  agencyName: string;
  agencyEmail?: string;
  clientName: string;
  engagementTitle?: string;
  preparedBy?: string;
  isPro: boolean;
}

export interface LicenseState {
  active: boolean;
  tier: "free" | "pro";
  key?: string;
  activationId?: string;
  organizationId?: string;
  customerEmail?: string;
  activatedAt?: string;
  lastValidatedAt?: string;
  expiresAt?: string | null;
  statusMessage: string;
}
