# owasp-dashboard/ · analysis of ../app

A tiny, dependency-free scanner plus a static HTML dashboard.

```bash
node scan.js            # or: npm run scan   (scans ../app by default)
node scan.js ../other   # scan another folder
open index.html         # double-click works too, no server needed
```

## How it works

1. **`rules.js`** lists the 10 categories of the OWASP Top 10:2025 and about 30 rules. Each rule is a regex on code lines, optionally with a context check (for example "an `/api/admin` route with no `role === 'admin'` in the next lines") or a file-level check (for example "no lockfile in the project"). Comment lines are ignored, so the explanations in `app/` never count as code.
2. **`scan.js`** walks `../app` (skipping `node_modules`), runs every rule and writes:
   - `data/report.json` for machines
   - `data/report.js`, the same data as `window.OWASP_REPORT`, so `index.html` opens from disk
3. **`index.html`** shows:
   - overall grade and risk score (0-100) with a severity donut
   - a criticality bar for each of the 10 categories
   - one card per category with every finding: file and line, code snippet, risk, fix, link to the OWASP page
   - severity filters

## Deep scan with Claude (optional)

`deep-scan.js` = the same rules + an AI review. It sends the source of `../app` to the Claude API (`@anthropic-ai/sdk`, model `claude-opus-5-6`), asks for OWASP Top 10:2025 findings as structured JSON, drops any that point to a file or line that doesn't exist or duplicate a rule finding, and writes the merged report. AI findings carry `"source": "ai"` and an **AI** badge in the dashboard.

**It needs your own API key and every run is billed API usage.**

```bash
npm install
cp .env.example .env     # put ANTHROPIC_API_KEY=sk-ant-... in it (never commit .env)
npm run deep-scan:dry-run   # free, lists what would be sent
npm run deep-scan
```

## Criticality

| Severity | Weight | Meaning |
|----------|--------|---------|
| critical | 10 | direct compromise: data theft, account takeover, code execution |
| high | 6 | serious, usually needs one more step |
| medium | 3 | weakens defenses or helps an attacker |
| low | 1 | hygiene, information disclosure |

A category's rating is its worst finding.

## Extend it

Add a rule object in `rules.js`, run `node scan.js`, reload the page. Then fix the flaw in `app/` and watch it disappear.
