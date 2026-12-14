# sqllint

Zero-dependency local **SQL Injection & Dangerous Query Static Auditor** — catches template-literal & string-concat SQLi, `DELETE`/`UPDATE` without `WHERE`, `SELECT *`, dynamic `ORDER BY`, and leading-wildcard `LIKE '%...'` across 7 languages and `.sql` files in CI.

## Quick Start

```bash
npx @farryq/sqllint --demo
npx @farryq/sqllint src/ --sarif > sqllint.sarif
```

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/sqllint . --save-baseline .sqllint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/sqllint . --baseline .sqllint-baseline.json --fail-on high --markdown
```

Supports optional `.sqllintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// sqllint-disable-next-line RULE_ID
# sqllint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/sqllint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: sqllint.sarif
```
