# sqllint

Zero-dependency local **SQL Injection & Dangerous Query Static Auditor** — catches template-literal & string-concat SQLi, `DELETE`/`UPDATE` without `WHERE`, `SELECT *`, dynamic `ORDER BY`, and leading-wildcard `LIKE '%...'` across 7 languages and `.sql` files in CI.

## Quick Start

```bash
npx @farryq/sqllint --demo
npx @farryq/sqllint src/ --sarif > sqllint.sarif
```

## License
MIT
