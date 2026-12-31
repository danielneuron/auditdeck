import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { AuditFinding, AuditReport, PillarId, PillarScore, RepoMetrics, ScanCoverage, Severity } from "../types.js";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "target",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  ".test-build",
  "coverage",
  ".turbo",
]);

const SOURCE_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rs",
  ".java",
  ".kt",
  ".rb",
  ".php",
  ".cs",
  ".cpp",
  ".c",
  ".h",
  ".swift",
  ".vue",
  ".svelte",
  ".sql",
  ".sh",
]);

const TEXT_SCAN_EXTS = new Set([
  ...SOURCE_EXTS,
  ".json",
  ".yaml",
  ".yml",
  ".toml",
  ".env",
  ".ini",
  ".cfg",
  ".conf",
  ".xml",
  ".md",
  ".txt",
  ".dockerfile",
]);

interface SecretRule {
  id: string;
  title: string;
  severity: Severity;
  regex: RegExp;
  remediation: string;
}

const SECRET_RULES: SecretRule[] = [
  {
    id: "SEC-AWS-KEY",
    title: "Hardcoded AWS Access Key ID",
    severity: "CRITICAL",
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    remediation: "Revoke the IAM access key immediately in AWS Console and inject credentials via environment variables or IAM roles.",
  },
  {
    id: "SEC-STRIPE-LIVE",
    title: "Hardcoded Stripe Live Secret Key",
    severity: "CRITICAL",
    regex: /\bsk_live_[0-9a-zA-Z]{20,}\b/,
    remediation: "Roll the Stripe live key immediately in the Stripe Dashboard and load it strictly from secret manager/env.",
  },
  {
    id: "SEC-GITHUB-TOKEN",
    title: "Hardcoded GitHub Personal Access Token",
    severity: "CRITICAL",
    regex: /\b(ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})\b/,
    remediation: "Revoke the GitHub token in Developer Settings and use short-lived OIDC or repository secrets.",
  },
  {
    id: "SEC-PRIVATE-KEY",
    title: "Committed Private Key Material",
    severity: "CRITICAL",
    regex: /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
    remediation: "Remove the private key from repository and git history, rotate the key pair, and mount keys at runtime.",
  },
  {
    id: "SEC-AI-API-KEY",
    title: "Hardcoded AI Provider API Key",
    severity: "HIGH",
    regex: /\b(sk-ant-api[0-9A-Za-z_-]{20,}|sk-proj-[0-9A-Za-z_-]{20,})\b/,
    remediation: "Rotate the API key in the provider dashboard and move it to `.env` (excluded via `.gitignore`).",
  },
  {
    id: "SEC-DB-CRED",
    title: "Hardcoded Database Connection Password",
    severity: "HIGH",
    regex: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis):\/\/[^:\s/]+:[^@\s$<{]{6,}@[^\s"'`]+/i,
    remediation: "Move database connection strings to runtime environment variables (`DATABASE_URL`) and rotate credentials.",
  },
];

interface WalkResult {
  files: string[];
  truncated: boolean;
  unreadableDirs: number;
}

function normalizeMaxFiles(maxFiles?: number): number {
  if (typeof maxFiles === "number" && Number.isFinite(maxFiles) && maxFiles >= 1) {
    return Math.floor(maxFiles);
  }
  return 6000;
}

function validateTargetDir(root: string): void {
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Target directory does not exist: ${root}`);
  }
}

function walkRepo(root: string, maxFiles = 6000): WalkResult {
  const limit = normalizeMaxFiles(maxFiles);
  validateTargetDir(root);
  const out: string[] = [];
  const stack: string[] = [root];
  let truncated = false;
  let unreadableDirs = 0;

  while (stack.length > 0 && !truncated) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      unreadableDirs += 1;
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        stack.push(full);
      } else if (entry.isFile()) {
        if (out.length >= limit) {
          truncated = true;
          break;
        }
        out.push(full);
      }
    }
  }
  return { files: out, truncated, unreadableDirs };
}

function safeGit(cwd: string, args: string[]): string | null {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 4000,
    }).trim();
  } catch {
    return null;
  }
}

function gradeFromScore(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 88) return "A";
  if (score >= 76) return "B";
  if (score >= 62) return "C";
  if (score >= 48) return "D";
  return "F";
}

function penaltyForSeverity(sev: Severity): number {
  switch (sev) {
    case "CRITICAL":
      return 30;
    case "HIGH":
      return 18;
    case "MEDIUM":
      return 9;
    case "LOW":
      return 4;
    default:
      return 0;
  }
}

function rankSeverity(sev: Severity): number {
  switch (sev) {
    case "CRITICAL":
      return 0;
    case "HIGH":
      return 1;
    case "MEDIUM":
      return 2;
    case "LOW":
      return 3;
    case "PASS":
      return 4;
  }
}

function scanSecretsForWalk(abs: string, walk: WalkResult, maxFiles: number): { findings: AuditFinding[]; coverage: ScanCoverage } {
  const findings: AuditFinding[] = [];
  const seenKey = new Set<string>();
  let unreadableFiles = 0;

  for (const full of walk.files) {
    const rel = path.relative(abs, full).replace(/\\/g, "/");
    const base = path.basename(full);
    const ext = path.extname(full).toLowerCase();

    // Flag committed .env files (excluding safe example/template variants)
    if (
      /^\.env(\.[a-z0-9_-]+)?$/i.test(base) &&
      !/(example|sample|template|dist|test)$/i.test(base)
    ) {
      findings.push({
        id: "SEC-DOTENV-PRESENT",
        pillar: "security",
        severity: "HIGH",
        title: `Live environment file present (${rel})`,
        detail: "Non-template `.env` file detected in repository tree. Verify it is git-ignored and excluded from client handover archives.",
        file: rel,
        remediation: "Ensure `.env*` (except `.env.example`) is listed in `.gitignore` and provide a sanitized `.env.example` for handover.",
        effort: "Quick Win (<1h)",
      });
    }

    const shouldRead =
      TEXT_SCAN_EXTS.has(ext) || base === "Dockerfile" || base.startsWith(".env");
    if (!shouldRead) continue;

    let stat: fs.Stats;
    try {
      stat = fs.statSync(full);
    } catch {
      unreadableFiles += 1;
      continue;
    }
    if (stat.size > 512 * 1024) continue;

    let content: string;
    try {
      content = fs.readFileSync(full, "utf8");
    } catch {
      unreadableFiles += 1;
      continue;
    }
    if (content.includes("\u0000")) continue;

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const rule of SECRET_RULES) {
        const m = line.match(rule.regex);
        if (!m) continue;
        // Skip obvious documentation placeholders
        const sample = m[0];
        if (/example|placeholder|xxxx|0000|dummy|fake|your_/i.test(sample)) continue;
        const dedup = `${rule.id}:${rel}:${i + 1}`;
        if (seenKey.has(dedup)) continue;
        seenKey.add(dedup);
        const masked =
          sample.length > 8
            ? `${sample.slice(0, 4)}***${sample.slice(-3)}`
            : "***redacted***";
        findings.push({
          id: rule.id,
          pillar: "security",
          severity: rule.severity,
          title: rule.title,
          detail: `Detected potential secret (${masked}) at ${rel}:${i + 1}. Raw value masked for safety.`,
          file: rel,
          line: i + 1,
          remediation: rule.remediation,
          effort: "Quick Win (<1h)",
        });
      }
    }
  }

  const coverage: ScanCoverage = {
    complete: !walk.truncated && walk.unreadableDirs === 0 && unreadableFiles === 0,
    filesVisited: walk.files.length,
    maxFiles,
    truncated: walk.truncated,
    unreadableDirs: walk.unreadableDirs,
    unreadableFiles,
  };
  return { findings, coverage };
}

export function scanSecretsDetailed(
  targetDir: string,
  options?: { maxFiles?: number },
): { findings: AuditFinding[]; coverage: ScanCoverage } {
  const abs = path.resolve(targetDir);
  const limit = normalizeMaxFiles(options?.maxFiles);
  const walk = walkRepo(abs, limit);
  return scanSecretsForWalk(abs, walk, limit);
}

export function scanSecretsInRepo(targetDir: string, options?: { maxFiles?: number }): AuditFinding[] {
  return scanSecretsDetailed(targetDir, options).findings;
}

export function auditRepository(
  targetDir: string,
  options?: { repoName?: string; maxFiles?: number },
): AuditReport {
  const abs = path.resolve(targetDir);
  const limit = normalizeMaxFiles(options?.maxFiles);
  const walk = walkRepo(abs, limit);
  const files = walk.files;
  const relFiles = files.map((f) => path.relative(abs, f).replace(/\\/g, "/"));
  const relSet = new Set(relFiles.map((r) => r.toLowerCase()));

  let sourceFiles = 0;
  let totalLines = 0;
  let testFileCount = 0;
  const fileSizes: Array<{ path: string; lines: number }> = [];

  for (let i = 0; i < files.length; i += 1) {
    const full = files[i];
    const rel = relFiles[i];
    const ext = path.extname(full).toLowerCase();
    if (!SOURCE_EXTS.has(ext)) continue;
    sourceFiles += 1;
    if (/(^|\/)(__tests__|tests?|spec)\//i.test(rel) || /\.(test|spec)\.[^.]+$/i.test(rel)) {
      testFileCount += 1;
    }
    try {
      const st = fs.statSync(full);
      if (st.size <= 1024 * 1024) {
        const lines = fs.readFileSync(full, "utf8").split(/\r?\n/).length;
        totalLines += lines;
        fileSizes.push({ path: rel, lines });
      }
    } catch {
      // ignore
    }
  }
  fileSizes.sort((a, b) => b.lines - a.lines);
  const largestFiles = fileSizes.slice(0, 5);

  const findings: AuditFinding[] = [];

  // --- Pillar 1: Security ---
  const secretResult = scanSecretsForWalk(abs, walk, limit);
  const secretFindings = secretResult.findings;
  const coverage = secretResult.coverage;
  findings.push(...secretFindings);
  if (!coverage.complete) {
    findings.push({
      id: "SEC-INCOMPLETE-SCAN",
      pillar: "security",
      severity: "HIGH",
      title: "Incomplete repository scan — secret coverage is partial",
      detail: `Traversal stopped or skipped entries (filesVisited=${coverage.filesVisited}, maxFiles=${coverage.maxFiles}, truncated=${coverage.truncated}, unreadableDirs=${coverage.unreadableDirs}, unreadableFiles=${coverage.unreadableFiles}). Cannot certify zero leaked secrets.`,
      remediation: "Re-run with a higher maxFiles limit or fix directory permissions so all files are scanned before certifying zero leaked secrets.",
      effort: "Quick Win (<1h)",
    });
  } else if (secretFindings.length === 0) {
    findings.push({
      id: "SEC-NO-LEAKED-SECRETS",
      pillar: "security",
      severity: "PASS",
      title: "No hardcoded API keys or private keys detected",
      detail: `Scanned ${files.length} files for AWS, Stripe, GitHub, AI provider keys, private keys, and DB passwords.`,
      remediation: "Keep pre-commit secret scanning enabled in CI.",
      effort: "Ongoing",
    });
  }

  if (!relSet.has(".gitignore")) {
    findings.push({
      id: "SEC-NO-GITIGNORE",
      pillar: "security",
      severity: "MEDIUM",
      title: "Missing .gitignore file",
      detail: "Without a `.gitignore`, local `.env` files, build artifacts, and editor caches are easily committed by mistake.",
      remediation: "Add a standard `.gitignore` covering `.env*`, dependency caches, and build directories.",
      effort: "Quick Win (<1h)",
    });
  } else {
    const gi = fs.readFileSync(path.join(abs, ".gitignore"), "utf8");
    if (!/\.env/i.test(gi)) {
      findings.push({
        id: "SEC-GITIGNORE-NO-ENV",
        pillar: "security",
        severity: "LOW",
        title: ".gitignore does not explicitly exclude .env files",
        detail: "Adding `.env` and `.env.local` to `.gitignore` reduces risk of accidental credential leaks during client maintenance.",
        file: ".gitignore",
        remediation: "Append `.env` and `.env*.local` to `.gitignore`.",
        effort: "Quick Win (<1h)",
      });
    }
  }

  const dockerPath = path.join(abs, "Dockerfile");
  const hasDocker = fs.existsSync(dockerPath);
  if (hasDocker) {
    const dockerText = fs.readFileSync(dockerPath, "utf8");
    if (/^FROM\s+\S+:latest\b/im.test(dockerText)) {
      findings.push({
        id: "SEC-DOCKER-LATEST",
        pillar: "security",
        severity: "MEDIUM",
        title: "Dockerfile uses mutable `:latest` base image tag",
        detail: "Mutable image tags make production builds non-reproducible during client handover.",
        file: "Dockerfile",
        remediation: "Pin base images to an explicit major.minor version or SHA256 digest.",
        effort: "Quick Win (<1h)",
      });
    }
  }

  // --- Pillar 2: Dependencies & Supply Chain ---
  const ecosystems: string[] = [];
  let dependencyCount = 0;
  let devDependencyCount = 0;
  let hasLockfile = false;

  const pkgPath = path.join(abs, "package.json");
  if (fs.existsSync(pkgPath)) {
    ecosystems.push("Node.js");
    hasLockfile =
      hasLockfile ||
      relSet.has("package-lock.json") ||
      relSet.has("pnpm-lock.yaml") ||
      relSet.has("yarn.lock") ||
      relSet.has("bun.lock") ||
      relSet.has("bun.lockb");
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        engines?: Record<string, string>;
        scripts?: Record<string, string>;
      };
      const deps = pkg.dependencies ?? {};
      const devDeps = pkg.devDependencies ?? {};
      dependencyCount += Object.keys(deps).length;
      devDependencyCount += Object.keys(devDeps).length;

      const wildcards = Object.entries({ ...deps, ...devDeps }).filter(
        ([, v]) => v === "*" || v === "latest",
      );
      if (wildcards.length > 0) {
        findings.push({
          id: "DEP-WILDCARD-VERSION",
          pillar: "dependencies",
          severity: "HIGH",
          title: `Unpinned wildcard/latest dependency versions (${wildcards.length})`,
          detail: `Packages with unpinned versions: ${wildcards.map(([k]) => k).slice(0, 6).join(", ")}.`,
          file: "package.json",
          remediation: "Pin all dependencies to explicit semver ranges and regenerate the lockfile.",
          effort: "Quick Win (<1h)",
        });
      }
      if (!pkg.engines?.node) {
        findings.push({
          id: "DEP-NO-NODE-ENGINE",
          pillar: "dependencies",
          severity: "LOW",
          title: "No `engines.node` version specified in package.json",
          detail: "Specifying the supported Node.js runtime prevents onboarding/deployment mismatches for the receiving team.",
          file: "package.json",
          remediation: 'Add `"engines": { "node": ">=20.0.0" }` (matching CI) to `package.json`.',
          effort: "Quick Win (<1h)",
        });
      }
    } catch {
      findings.push({
        id: "DEP-INVALID-PKG",
        pillar: "dependencies",
        severity: "HIGH",
        title: "Malformed package.json",
        detail: "Could not parse `package.json` as valid JSON.",
        file: "package.json",
        remediation: "Fix JSON syntax errors in `package.json`.",
        effort: "Quick Win (<1h)",
      });
    }
  }
  if (relSet.has("pyproject.toml") || relSet.has("requirements.txt")) {
    ecosystems.push("Python");
    hasLockfile =
      hasLockfile || relSet.has("uv.lock") || relSet.has("poetry.lock") || relSet.has("pipfile.lock");
  }
  if (relSet.has("cargo.toml")) {
    ecosystems.push("Rust");
    hasLockfile = hasLockfile || relSet.has("cargo.lock");
  }
  if (relSet.has("go.mod")) {
    ecosystems.push("Go");
    hasLockfile = hasLockfile || relSet.has("go.sum");
  }

  if (ecosystems.length > 0 && !hasLockfile) {
    findings.push({
      id: "DEP-MISSING-LOCKFILE",
      pillar: "dependencies",
      severity: "HIGH",
      title: "Missing dependency lockfile",
      detail: `Detected ${ecosystems.join(", ")} manifest(s) without a committed lockfile, risking non-deterministic installs.`,
      remediation: "Commit the package manager lockfile (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `Cargo.lock`, or `go.sum`).",
      effort: "Quick Win (<1h)",
    });
  } else if (hasLockfile) {
    findings.push({
      id: "DEP-LOCKFILE-OK",
      pillar: "dependencies",
      severity: "PASS",
      title: "Deterministic dependency lockfile committed",
      detail: `Verified committed lockfile for ${ecosystems.join(", ")} (${dependencyCount} runtime / ${devDependencyCount} dev deps).`,
      remediation: "Run automated dependency vulnerability audits in CI.",
      effort: "Ongoing",
    });
  }

  // --- Pillar 3: Testing & CI/CD ---
  const hasCi =
    relFiles.some((r) => /^\.github\/workflows\/.+\.(ya?ml)$/i.test(r)) ||
    relSet.has(".gitlab-ci.yml") ||
    relSet.has("jenkinsfile") ||
    relSet.has(".circleci/config.yml");
  const hasTests = testFileCount > 0;

  if (!hasCi) {
    findings.push({
      id: "CI-MISSING",
      pillar: "testing_ci",
      severity: "HIGH",
      title: "No CI/CD workflow configuration detected",
      detail: "No GitHub Actions, GitLab CI, Jenkins, or CircleCI pipeline found in the repository.",
      remediation: "Add a CI pipeline running typecheck, linter, and automated test suite on every push and pull request.",
      effort: "Half Day",
    });
  } else {
    findings.push({
      id: "CI-PRESENT",
      pillar: "testing_ci",
      severity: "PASS",
      title: "Automated CI/CD pipeline configured",
      detail: "Continuous integration workflow files are present in the repository.",
      remediation: "Ensure branch protection requires CI checks before merging.",
      effort: "Ongoing",
    });
  }

  if (!hasTests) {
    findings.push({
      id: "TEST-NONE",
      pillar: "testing_ci",
      severity: "HIGH",
      title: "No automated test files detected",
      detail: "No `*.test.*`, `*.spec.*`, or `tests/` files were found, increasing regression risk during client handover.",
      remediation: "Add smoke and regression tests for critical business paths before final client sign-off.",
      effort: "1-2 Days",
    });
  } else {
    findings.push({
      id: "TEST-PRESENT",
      pillar: "testing_ci",
      severity: "PASS",
      title: `Automated test suite present (${testFileCount} test file${testFileCount === 1 ? "" : "s"})`,
      detail: "Automated test files detected across the repository.",
      remediation: "Track test execution in CI and maintain coverage on core modules.",
      effort: "Ongoing",
    });
  }

  const tsconfigPath = path.join(abs, "tsconfig.json");
  if (fs.existsSync(tsconfigPath)) {
    const tsRaw = fs.readFileSync(tsconfigPath, "utf8");
    if (!/"strict"\s*:\s*true/.test(tsRaw)) {
      findings.push({
        id: "QUAL-TS-NON-STRICT",
        pillar: "testing_ci",
        severity: "MEDIUM",
        title: "TypeScript strict mode is not enabled",
        detail: "`tsconfig.json` does not set `\"strict\": true`, allowing implicit `any` and nullability bugs.",
        file: "tsconfig.json",
        remediation: "Enable `\"strict\": true` in `tsconfig.json` and fix resulting type issues.",
        effort: "Half Day",
      });
    }
  }

  // --- Pillar 4: Git Health & Bus Factor ---
  const isGitRepo = safeGit(abs, ["rev-parse", "--is-inside-work-tree"]) === "true";
  let totalCommits = 0;
  let commitsLast90d = 0;
  let contributors = 0;
  let topAuthorSharePct = 0;
  let busFactor = 0;
  let defaultBranch: string | undefined;
  let latestCommitDate: string | undefined;
  let detectedRepoName = options?.repoName || path.basename(abs);

  if (isGitRepo) {
    const remote = safeGit(abs, ["config", "--get", "remote.origin.url"]);
    if (!options?.repoName && remote) {
      const m = remote.match(/([^/:]+?)(?:\.git)?$/);
      if (m && m[1]) detectedRepoName = m[1];
    }
    defaultBranch = safeGit(abs, ["rev-parse", "--abbrev-ref", "HEAD"]) || undefined;
    latestCommitDate = safeGit(abs, ["log", "-1", "--format=%cs"]) || undefined;
    totalCommits = Number(safeGit(abs, ["rev-list", "--count", "HEAD"]) || 0);
    commitsLast90d = Number(
      safeGit(abs, ["rev-list", "--count", "--since=90 days ago", "HEAD"]) || 0,
    );
    const shortlog = safeGit(abs, ["shortlog", "-sn", "HEAD"]);
    if (shortlog) {
      const counts = shortlog
        .split(/\r?\n/)
        .map((l) => Number(l.trim().split(/\s+/)[0]))
        .filter((n) => Number.isFinite(n) && n > 0)
        .sort((a, b) => b - a);
      contributors = counts.length;
      const sum = counts.reduce((a, b) => a + b, 0);
      if (sum > 0 && counts.length > 0) {
        topAuthorSharePct = Math.round((counts[0] / sum) * 100);
        // Bus factor = fewest authors accounting for >= 50% of commits
        let acc = 0;
        let bf = 0;
        for (const c of counts) {
          acc += c;
          bf += 1;
          if (acc / sum >= 0.5) break;
        }
        busFactor = bf;
      }
    }

    if (totalCommits >= 15 && busFactor <= 1 && topAuthorSharePct >= 85) {
      findings.push({
        id: "GIT-BUS-FACTOR-1",
        pillar: "git_health",
        severity: "MEDIUM",
        title: `Single-contributor concentration (Bus Factor = 1, ${topAuthorSharePct}% commits)`,
        detail: `One engineer authored ${topAuthorSharePct}% of ${totalCommits} commits across ${contributors} contributor(s). High knowledge-transfer risk on handover.`,
        remediation: "Schedule structured code walkthroughs, document deployment runbooks, and require PR reviews from a second engineer.",
        effort: "Half Day",
      });
    } else if (totalCommits > 0) {
      findings.push({
        id: "GIT-HISTORY-OK",
        pillar: "git_health",
        severity: "PASS",
        title: `Active Git history (${totalCommits} commits, ${contributors} contributor${contributors === 1 ? "" : "s"})`,
        detail: `${commitsLast90d} commit(s) in the last 90 days; latest commit ${latestCommitDate || "unknown"}.`,
        remediation: "Continue conventional commits and tagged releases.",
        effort: "Ongoing",
      });
    }
  } else {
    findings.push({
      id: "GIT-NOT-A-REPO",
      pillar: "git_health",
      severity: "MEDIUM",
      title: "Directory is not a Git repository",
      detail: "Audit target has no `.git` history, preventing commit velocity and bus-factor verification.",
      remediation: "Initialize Git version control and include full commit history in client handover.",
      effort: "Quick Win (<1h)",
    });
  }

  const oversized = largestFiles.filter((f) => f.lines >= 700);
  if (oversized.length > 0) {
    findings.push({
      id: "GIT-LARGE-MODULES",
      pillar: "git_health",
      severity: "LOW",
      title: `Large monolithic source file(s) detected (${oversized.length} files >= 700 LOC)`,
      detail: `Hotspots: ${oversized.map((f) => `${f.path} (${f.lines} LOC)`).join(", ")}.`,
      file: oversized[0].path,
      remediation: "Refactor high-churn monolithic files into smaller, unit-tested domain modules.",
      effort: "1-2 Days",
    });
  }

  // --- Pillar 5: Documentation & Handover Readiness ---
  const readmeFile = relFiles.find((r) => /^readme\.md$/i.test(r));
  const hasLicense = relFiles.some((r) => /^license(\.md|\.txt)?$/i.test(r));
  const hasEnvExample = relFiles.some((r) => /^\.env\.(example|sample|template)$/i.test(r));

  if (!readmeFile) {
    findings.push({
      id: "DOC-NO-README",
      pillar: "documentation",
      severity: "HIGH",
      title: "Missing root README.md",
      detail: "No setup instructions, architecture overview, or local run guide found at repository root.",
      remediation: "Create a `README.md` with prerequisites, setup steps, environment variables, testing, and deployment commands.",
      effort: "Half Day",
    });
  } else {
    const readmeSize = fs.statSync(path.join(abs, readmeFile)).size;
    if (readmeSize < 300) {
      findings.push({
        id: "DOC-THIN-README",
        pillar: "documentation",
        severity: "MEDIUM",
        title: `Root ${readmeFile} is minimal (${readmeSize} bytes)`,
        detail: "Short README files slow down onboarding for the client's internal engineering team.",
        file: readmeFile,
        remediation: "Expand README with architecture diagram, env vars, local dev commands, and production deploy runbook.",
        effort: "Half Day",
      });
    } else {
      findings.push({
        id: "DOC-README-OK",
        pillar: "documentation",
        severity: "PASS",
        title: `Root ${readmeFile} present (${readmeSize.toLocaleString()} bytes)`,
        detail: "Repository contains substantial onboarding documentation.",
        file: readmeFile,
        remediation: "Keep setup commands synchronized with CI.",
        effort: "Ongoing",
      });
    }
  }

  if (!hasLicense) {
    findings.push({
      id: "DOC-NO-LICENSE",
      pillar: "documentation",
      severity: "MEDIUM",
      title: "No LICENSE file at repository root",
      detail: "Clear IP ownership or open-source license terms are essential during client handover or M&A due diligence.",
      remediation: "Add an explicit `LICENSE` file (commercial client assignment notice or OSS license).",
      effort: "Quick Win (<1h)",
    });
  }

  if (!hasEnvExample && relFiles.some((r) => /^\.env/i.test(path.basename(r)))) {
    findings.push({
      id: "DOC-NO-ENV-EXAMPLE",
      pillar: "documentation",
      severity: "LOW",
      title: "Missing .env.example template",
      detail: "Providing a documented `.env.example` eliminates configuration guesswork during deployment handover.",
      remediation: "Add `.env.example` listing every required variable with non-secret placeholder values.",
      effort: "Quick Win (<1h)",
    });
  }

  findings.sort((a, b) => rankSeverity(a.severity) - rankSeverity(b.severity));

  const pillarMeta: Array<{ id: PillarId; label: string; weight: number }> = [
    { id: "security", label: "Security & Secret Hygiene", weight: 0.3 },
    { id: "dependencies", label: "Dependencies & Supply Chain", weight: 0.2 },
    { id: "testing_ci", label: "Testing, CI/CD & Quality", weight: 0.2 },
    { id: "git_health", label: "Git Bus-Factor & Maintainability", weight: 0.15 },
    { id: "documentation", label: "Documentation & Handover", weight: 0.15 },
  ];

  const pillars: PillarScore[] = pillarMeta.map((pm) => {
    const pFindings = findings.filter((f) => f.pillar === pm.id && f.severity !== "PASS");
    const penalty = pFindings.reduce((acc, f) => acc + penaltyForSeverity(f.severity), 0);
    const score = Math.max(0, Math.min(100, 100 - penalty));
    return {
      id: pm.id,
      label: pm.label,
      score,
      weight: pm.weight,
      findingsCount: pFindings.length,
      criticalOrHigh: pFindings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length,
    };
  });

  const overallScore = Math.round(
    pillars.reduce((acc, p) => acc + p.score * p.weight, 0),
  );

  const summary = {
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    low: findings.filter((f) => f.severity === "LOW").length,
    passed: findings.filter((f) => f.severity === "PASS").length,
  };

  const metrics: RepoMetrics = {
    totalFiles: files.length,
    sourceFiles,
    totalLines,
    largestFiles,
    ecosystems,
    dependencyCount,
    devDependencyCount,
    hasLockfile,
    hasCi,
    hasTests,
    testFileCount,
    hasDocker,
    hasLicense,
    git: {
      isGitRepo,
      totalCommits,
      commitsLast90d,
      contributors,
      topAuthorSharePct,
      busFactor,
      defaultBranch,
      latestCommitDate,
    },
  };

  return {
    schemaVersion: "1.0",
    generatedAt: new Date().toISOString(),
    isDemo: false,
    repoName: detectedRepoName,
    targetPath: abs,
    overallScore,
    grade: gradeFromScore(overallScore),
    pillars,
    metrics,
    findings,
    summary,
    coverage,
  };
}

/**
 * Consolidates multiple repository AuditReports into one portfolio/M&A dossier.
 */
export function mergeAuditReports(reports: AuditReport[], portfolioName = "Client Portfolio"): AuditReport {
  if (reports.length === 0) throw new Error("At least one AuditReport is required to merge.");
  const includedRepos = reports.map((r) => r.repoName);
  const findings: AuditFinding[] = [];
  for (const r of reports) {
    for (const f of r.findings) {
      findings.push({
        ...f,
        title: `[${r.repoName}] ${f.title}`,
        file: f.file ? `${r.repoName}/${f.file}` : undefined,
      });
    }
  }
  findings.sort((a, b) => rankSeverity(a.severity) - rankSeverity(b.severity));

  const pillarIds: PillarId[] = ["security", "dependencies", "testing_ci", "git_health", "documentation"];
  const pillars: PillarScore[] = pillarIds.map((pid) => {
    const matching = reports.map((r) => r.pillars.find((p) => p.id === pid)!).filter(Boolean);
    const avgScore = Math.round(matching.reduce((a, p) => a + p.score, 0) / matching.length);
    return {
      id: pid,
      label: matching[0].label,
      score: avgScore,
      weight: matching[0].weight,
      findingsCount: matching.reduce((a, p) => a + p.findingsCount, 0),
      criticalOrHigh: matching.reduce((a, p) => a + p.criticalOrHigh, 0),
    };
  });

  const overallScore = Math.round(pillars.reduce((a, p) => a + p.score * p.weight, 0));
  const ecoSet = new Set<string>();
  reports.forEach((r) => r.metrics.ecosystems.forEach((e) => ecoSet.add(e)));

  return {
    schemaVersion: "1.0",
    generatedAt: new Date().toISOString(),
    isDemo: reports.some((r) => r.isDemo),
    repoName: portfolioName,
    targetPath: `${reports.length} repositories`,
    overallScore,
    grade: gradeFromScore(overallScore),
    pillars,
    metrics: {
      totalFiles: reports.reduce((a, r) => a + r.metrics.totalFiles, 0),
      sourceFiles: reports.reduce((a, r) => a + r.metrics.sourceFiles, 0),
      totalLines: reports.reduce((a, r) => a + r.metrics.totalLines, 0),
      largestFiles: reports
        .flatMap((r) => r.metrics.largestFiles.map((lf) => ({ path: `${r.repoName}/${lf.path}`, lines: lf.lines })))
        .sort((a, b) => b.lines - a.lines)
        .slice(0, 5),
      ecosystems: Array.from(ecoSet),
      dependencyCount: reports.reduce((a, r) => a + r.metrics.dependencyCount, 0),
      devDependencyCount: reports.reduce((a, r) => a + r.metrics.devDependencyCount, 0),
      hasLockfile: reports.every((r) => r.metrics.hasLockfile),
      hasCi: reports.every((r) => r.metrics.hasCi),
      hasTests: reports.every((r) => r.metrics.hasTests),
      testFileCount: reports.reduce((a, r) => a + r.metrics.testFileCount, 0),
      hasDocker: reports.some((r) => r.metrics.hasDocker),
      hasLicense: reports.every((r) => r.metrics.hasLicense),
      git: {
        isGitRepo: reports.some((r) => r.metrics.git.isGitRepo),
        totalCommits: reports.reduce((a, r) => a + r.metrics.git.totalCommits, 0),
        commitsLast90d: reports.reduce((a, r) => a + r.metrics.git.commitsLast90d, 0),
        contributors: Math.max(...reports.map((r) => r.metrics.git.contributors)),
        topAuthorSharePct: Math.max(...reports.map((r) => r.metrics.git.topAuthorSharePct)),
        busFactor: Math.min(...reports.map((r) => r.metrics.git.busFactor || 1)),
      },
    },
    findings,
    summary: {
      critical: findings.filter((f) => f.severity === "CRITICAL").length,
      high: findings.filter((f) => f.severity === "HIGH").length,
      medium: findings.filter((f) => f.severity === "MEDIUM").length,
      low: findings.filter((f) => f.severity === "LOW").length,
      passed: findings.filter((f) => f.severity === "PASS").length,
    },
    includedRepos,
  };
}

export function buildDemoAuditReport(): AuditReport {
  const findings: AuditFinding[] = [
    {
      id: "SEC-DOTENV-PRESENT",
      pillar: "security",
      severity: "HIGH",
      title: "Live environment file present (.env.production)",
      detail: "Non-template `.env.production` detected in project tree. Risk of leaking credentials in handover archives.",
      file: ".env.production",
      remediation: "Exclude `.env.production` via `.gitignore`, rotate credentials, and ship `.env.example`.",
      effort: "Quick Win (<1h)",
    },
    {
      id: "DEP-WILDCARD-VERSION",
      pillar: "dependencies",
      severity: "HIGH",
      title: "Unpinned wildcard/latest dependency versions (2)",
      detail: "Packages with unpinned versions: stripe-sdk, pdf-helper.",
      file: "package.json",
      remediation: "Pin all dependencies to explicit semver ranges and regenerate `package-lock.json`.",
      effort: "Quick Win (<1h)",
    },
    {
      id: "QUAL-TS-NON-STRICT",
      pillar: "testing_ci",
      severity: "MEDIUM",
      title: "TypeScript strict mode is not enabled",
      detail: "`tsconfig.json` does not enable `\"strict\": true`.",
      file: "tsconfig.json",
      remediation: "Enable `\"strict\": true` and fix nullability issues before scaling the client team.",
      effort: "Half Day",
    },
    {
      id: "GIT-BUS-FACTOR-1",
      pillar: "git_health",
      severity: "MEDIUM",
      title: "Single-contributor concentration (Bus Factor = 1, 91% commits)",
      detail: "One contractor authored 91% of 148 commits. Knowledge-transfer risk during handover.",
      remediation: "Run a 90-minute architecture walkthrough and document deployment runbooks.",
      effort: "Half Day",
    },
    {
      id: "DOC-NO-LICENSE",
      pillar: "documentation",
      severity: "MEDIUM",
      title: "No LICENSE file at repository root",
      detail: "Explicit IP ownership / commercial license file missing.",
      remediation: "Add `LICENSE` confirming client IP assignment.",
      effort: "Quick Win (<1h)",
    },
    {
      id: "CI-PRESENT",
      pillar: "testing_ci",
      severity: "PASS",
      title: "Automated CI/CD pipeline configured",
      detail: "GitHub Actions workflows verified on pull requests.",
      remediation: "Keep required status checks enforced on main.",
      effort: "Ongoing",
    },
    {
      id: "TEST-PRESENT",
      pillar: "testing_ci",
      severity: "PASS",
      title: "Automated test suite present (14 test files)",
      detail: "Unit and integration test files cover core billing and API flows.",
      remediation: "Maintain coverage targets.",
      effort: "Ongoing",
    },
  ];

  return {
    schemaVersion: "1.0",
    generatedAt: new Date().toISOString(),
    isDemo: true,
    repoName: "acme-payments-platform",
    targetPath: "/demo/acme-payments-platform",
    overallScore: 81,
    grade: "B",
    pillars: [
      { id: "security", label: "Security & Secret Hygiene", score: 82, weight: 0.3, findingsCount: 1, criticalOrHigh: 1 },
      { id: "dependencies", label: "Dependencies & Supply Chain", score: 82, weight: 0.2, findingsCount: 1, criticalOrHigh: 1 },
      { id: "testing_ci", label: "Testing, CI/CD & Quality", score: 91, weight: 0.2, findingsCount: 1, criticalOrHigh: 0 },
      { id: "git_health", label: "Git Bus-Factor & Maintainability", score: 78, weight: 0.15, findingsCount: 1, criticalOrHigh: 0 },
      { id: "documentation", label: "Documentation & Handover", score: 72, weight: 0.15, findingsCount: 1, criticalOrHigh: 0 },
    ],
    metrics: {
      totalFiles: 142,
      sourceFiles: 96,
      totalLines: 14820,
      largestFiles: [
        { path: "src/billing/reconcile.ts", lines: 540 },
        { path: "src/api/webhooks.ts", lines: 412 },
        { path: "src/db/ledger.ts", lines: 338 },
      ],
      ecosystems: ["Node.js"],
      dependencyCount: 18,
      devDependencyCount: 12,
      hasLockfile: true,
      hasCi: true,
      hasTests: true,
      testFileCount: 14,
      hasDocker: true,
      hasLicense: false,
      git: {
        isGitRepo: true,
        totalCommits: 148,
        commitsLast90d: 64,
        contributors: 3,
        topAuthorSharePct: 91,
        busFactor: 1,
        defaultBranch: "main",
        latestCommitDate: new Date().toISOString().slice(0, 10),
      },
    },
    findings,
    summary: { critical: 0, high: 2, medium: 3, low: 0, passed: 2 },
  };
}
