import { describe, expect, it } from "vitest";
import { lintSqlSource } from "../src/auditor.js";

describe("sqllint v0.5.0 Prisma raw unsafe & TRUNCATE rules", () => {
  it("flags $queryRawUnsafe and TRUNCATE TABLE", () => {
    const src = `const rows = await prisma.$queryRawUnsafe("SELECT id FROM users WHERE email = '" + email + "'");\nawait db.query("TRUNCATE TABLE audit_logs;");\n`;
    const findings = lintSqlSource(src, "src/repo.ts");
    expect(findings.some((f) => f.rule === "SQL008-PRISMA-RAW-UNSAFE")).toBe(true);
    expect(findings.some((f) => f.rule === "SQL009-DESTRUCTIVE-TRUNCATE")).toBe(true);
  });
});
