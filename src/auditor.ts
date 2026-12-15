import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface AuditReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const TARGET_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".php", ".java", ".rb", ".sql"]);

export function lintSqlSource(content: string, fileLabel = "queries.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("--") || trimmed.startsWith("#")) return;

    if (/`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL001-TEMPLATE-LITERAL-INJECTION",
        severity: "critical",
        message: "SQL query interpolates variable via template literal (${...}) — SQL injection risk.",
        fix: "Use parameterized placeholders ($1, ?) and pass user values in the parameter array.",
      });
    }

    if (
      /"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+\s*[A-Za-z_$]/i.test(raw) ||
      /'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+\s*[A-Za-z_$]/i.test(raw) ||
      /f['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{[^}]+\}/i.test(raw)
    ) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL002-STRING-CONCAT-INJECTION",
        severity: "critical",
        message: "SQL query built via string concatenation or Python f-string — SQL injection risk.",
        fix: "Use bound parameters (cursor.execute(sql, (val,)) or prepared statements).",
      });
    }

    if (/\bDELETE\s+FROM\s+[A-Za-z0-9_."`]+\s*(?:;|['"`]|$)/i.test(raw) && !/\bWHERE\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL003-DELETE-WITHOUT-WHERE",
        severity: "critical",
        message: "DELETE FROM statement has no WHERE clause and will wipe the entire table.",
        fix: "Add an explicit WHERE predicate or use TRUNCATE intentionally in maintenance scripts.",
      });
    }

    if (/\bUPDATE\s+[A-Za-z0-9_."`]+\s+SET\b/i.test(raw) && !/\bWHERE\b/i.test(raw) && /[;'"]/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL004-UPDATE-WITHOUT-WHERE",
        severity: "critical",
        message: "UPDATE statement lacks a WHERE clause and will overwrite every row in the table.",
        fix: "Add a scoped WHERE clause before executing UPDATE.",
      });
    }

    if (/\bSELECT\s+\*\s+FROM\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL005-SELECT-STAR-QUERY",
        severity: "low",
        message: "SELECT * over-fetches columns and can accidentally leak newly added sensitive columns.",
        fix: "Enumerate explicit column names in SELECT.",
      });
    }

    if (/\bORDER\s+BY\s+(?:\$\{|['"]\s*\+)/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL006-RAW-ORDER-BY-INTERPOLATION",
        severity: "high",
        message: "Dynamic ORDER BY clause interpolated directly into SQL (SQL injection risk).",
        fix: "Map user sort keys through a strict static allowlist before building ORDER BY.",
      });
    }

    if (/\bLIKE\s+['"]%[^'"]+['"]/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL007-LIKE-LEADING-WILDCARD",
        severity: "medium",
        message: "LIKE '%...' with a leading wildcard disables B-tree indexes and forces a full table scan.",
        fix: "Use full-text search, pg_trgm GIN index, or prefix matching ('foo%').",
      });
    }

    if (/\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL008-PRISMA-RAW-UNSAFE",
        severity: "critical",
        message: "Prisma $queryRawUnsafe / $executeRawUnsafe bypasses tagged-template parameterization (SQLi risk).",
        fix: "Replace with tagged-template prisma.$queryRaw`...` / prisma.$executeRaw`...`.",
      });
    }

    if (/\bTRUNCATE\s+TABLE\b/i.test(raw) && !/test|spec|fixture|seed/i.test(fileLabel)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "SQL009-DESTRUCTIVE-TRUNCATE",
        severity: "high",
        message: "TRUNCATE TABLE permanently erases all table data and bypasses row-level triggers.",
        fix: "Restrict TRUNCATE to isolated test fixtures or gated maintenance migrations.",
      });
    }
  });

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && TARGET_EXTS.has(path.extname(entry.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintSqlSource(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): AuditReport {
  const demo = `const q1 = \`SELECT * FROM users WHERE id = \${req.params.id} ORDER BY \${req.query.sort}\`;
const q2 = "SELECT id FROM orders WHERE email LIKE '%@acme.com' AND user = " + userId;
await db.query("DELETE FROM sessions;");
await db.query("UPDATE users SET active = false;");
`;
  return buildReport(lintSqlSource(demo, "src/repo.ts"), 1);
}
