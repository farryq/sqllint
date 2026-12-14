import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("sqllint", () => {
  it("catches SQLi template/concat, DELETE/UPDATE without WHERE, SELECT *, dynamic ORDER BY, and leading-wildcard LIKE", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("SQL001-TEMPLATE-LITERAL-INJECTION")).toBe(true);
    expect(rules.has("SQL002-STRING-CONCAT-INJECTION")).toBe(true);
    expect(rules.has("SQL003-DELETE-WITHOUT-WHERE")).toBe(true);
    expect(rules.has("SQL004-UPDATE-WITHOUT-WHERE")).toBe(true);
    expect(rules.has("SQL005-SELECT-STAR-QUERY")).toBe(true);
    expect(rules.has("SQL006-RAW-ORDER-BY-INTERPOLATION")).toBe(true);
    expect(rules.has("SQL007-LIKE-LEADING-WILDCARD")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
