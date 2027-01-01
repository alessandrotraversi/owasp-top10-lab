# OWASP Top 10 Lab

A hands-on study project for the **[OWASP Top 10:2025](https://top10.owasp.org/2025/)**, the reference list of the most critical web application security risks.

It has two parts, each in its own folder:

```
owasp-top10-lab/
├── README.md            ← you are here: what this is and how to run it
│
├── app/                 ← 1. THE TARGET: a small Node.js app with intentional flaws
│   ├── src/             ←    back-end (Express API, SQLite, S3 via LocalStack)
│   ├── public/          ←    front-end (plain HTML + JavaScript)
│   ├── Dockerfile
│   └── docker-compose.yml   (app + LocalStack)
│
└── owasp-dashboard/     ← 2. THE ANALYSIS: scans app/ and shows the results visually
    ├── rules.js         ←    one or more detection rules per Top 10 category
    ├── scan.js          ←    runs the rules on ../app and writes data/report.json
    ├── deep-scan.js     ←    optional: rules + an AI review with Claude (needs your API key)
    ├── index.html       ←    the dashboard (open it in a browser)
    └── data/            ←    generated report
```

**The idea:** `app/` is a realistic little product, and `owasp-dashboard/` audits it like a security review would, category by category, with a criticality rating for each finding.

![The dashboard: overall grade, findings by severity and criticality for each OWASP category](docs/images/dashboard-overview.png)

> [!WARNING]
> **`app/` is intentionally vulnerable.** It contains SQL injection, XSS, broken access control, hard-coded secrets and more, on purpose, for learning.
> Run it **only on your own machine**. It listens on `127.0.0.1` only. **Never deploy it** or expose it to a network.
> The only credentials in this repo are fake lab passwords and LocalStack's dummy `test`/`test` keys. There are no real secrets.

---

## The OWASP Top 10:2025 in one table

| Code | Category | Where to see it in `app/` |
|------|----------|---------------------------|
| A01 | Broken Access Control | read any note by id (IDOR), admin API with no role check, user-chosen S3 key |
| A02 | Security Misconfiguration | CORS `*`, stack traces to the client, public S3 objects, container as root |
| A03 | Software Supply Chain Failures | `"express": "*"`, `"latest"` deps, `node:latest` image, no lockfile |
| A04 | Cryptographic Failures | unsalted MD5 passwords, hard-coded token secret |
| A05 | Injection | SQL injection in search, XSS via `innerHTML` |
| A06 | Insecure Design | 4-digit password-reset code, predictable, returned by the API |
| A07 | Authentication Failures | default `admin/admin`, no rate limit, tokens that never expire, token in localStorage |
| A08 | Software or Data Integrity Failures | CDN script without SRI, prototype pollution via deep merge |
| A09 | Security Logging and Alerting Failures | passwords written to logs, failed logins not recorded |
| A10 | Mishandling of Exceptional Conditions | auth check that fails **open**, swallowed errors |

Every flaw in the code is marked with a comment like `[OWASP A05:2025 Injection]` followed by a `Fix:` hint, so you can read the code as a guided tour.

---

## Quick start

Requirements: **Node.js 22.13+** (for the built-in SQLite). Docker is optional.

### 1. Look at the analysis (no install)

```bash
cd owasp-dashboard
node scan.js          # scans ../app and writes data/report.json + data/report.js
open index.html       # macOS; on Linux: xdg-open index.html, or just double-click it
```

A report is already committed, so `index.html` works even before you run the scan.

![Running node scan.js in the terminal](docs/images/scan-terminal.gif)

Click a category to open a description of what it covers and which rules flagged the app, then scroll to the findings:

![Opening categories in the dashboard and scrolling to the findings](docs/images/dashboard-walkthrough.gif)

<details>
<summary>More screenshots</summary>

**A category opened:** what it means, typical impact, defence, and the rules that fired.

![A01 Broken Access Control expanded](docs/images/dashboard-category-detail.png)

**Findings:** one card per category, each finding with file and line, the code, the risk and the fix.

![Findings cards for A01, A02 and A03](docs/images/dashboard-findings.png)

</details>

### 2. Run the vulnerable app

**Option A, Node only** (everything works except file upload):

```bash
cd app
npm install
npm start             # http://127.0.0.1:3000
```

**Option B, Docker** (app + LocalStack, so upload to S3 works too):

```bash
cd app
docker compose up --build
# app:        http://127.0.0.1:3000
# LocalStack: http://127.0.0.1:4566  (fake AWS, nothing reaches a real account)
```

If LocalStack refuses to start and asks for an auth token, create a free LocalStack account and set `LOCALSTACK_AUTH_TOKEN`, or use Option A.

Logins: `alice / alice-lab-pass`, `bob / bob-lab-pass`, and the default `admin / admin` (that one is a flaw too).

### 3. Try a few attacks (on your own machine)

```bash
# A05 SQL injection: see every user's notes
curl -s "http://127.0.0.1:3000/api/search?q=%25'%20OR%201=1%20--" -H "Authorization: Bearer <token>"

# A10 fail-open + A01: admin data with NO token at all
curl -s http://127.0.0.1:3000/api/admin/users

# A06 insecure design: the reset code comes back in the response
curl -s -X POST http://127.0.0.1:3000/api/reset-request -H 'Content-Type: application/json' -d '{"username":"bob"}'
```

### 4. Optional: AI deep scan with Claude

`scan.js` only knows its 30 fixed rules. `deep-scan.js` runs the same rules as a base, then sends the source of `app/` to the [Claude API](https://platform.claude.com/docs) and asks for findings mapped to the OWASP Top 10:2025, including logic and design flaws that patterns miss. The two lists are merged, duplicates removed, and the dashboard marks AI findings with an **AI** badge.

> [!IMPORTANT]
> **You need your own Anthropic API key, and each run costs API usage** (the whole `app/` folder, about 23 KB of code, is sent once per run). The source code of the scanned folder is sent to Anthropic's API. The rule-based `node scan.js` stays free and offline.

```bash
cd owasp-dashboard
npm install                      # installs the official @anthropic-ai/sdk
cp .env.example .env             # then put your key in .env: ANTHROPIC_API_KEY=sk-ant-...
#   or: export ANTHROPIC_API_KEY=sk-ant-...
npm run deep-scan:dry-run        # free: shows which files would be sent
npm run deep-scan                # calls Claude, merges results into data/report.json
```

Get a key at [platform.claude.com](https://platform.claude.com) under API keys. `.env` is git-ignored: never commit a real key. Without a key the script stops with a message and leaves the current report untouched.

Details: model `claude-opus-5-6` with adaptive thinking and structured JSON output, so every finding has the same shape as the rule findings (category, severity, file, line, snippet, risk, fix). If the model declines the request, the API's server-side fallback retries it on another model. AI findings can be wrong: treat them as leads to check by hand, not as verdicts.

---

## Suggested study loop

1. Open the dashboard and pick a category.
2. Jump to the file and line it shows, read the `[OWASP ...]` comment.
3. Exploit it in the running app.
4. Apply the `Fix:` in the code.
5. Run `node scan.js` again and watch the finding disappear and the risk score drop.

## About the scanner

`owasp-dashboard/` is a **teaching scanner**: readable pattern and context checks, no dependencies. It is meant to show *how* automated analysis thinks, not to replace real tools. For real projects combine:

- **SAST** (reading code): Semgrep, CodeQL
- **Dependencies / supply chain**: `npm audit`, OWASP Dependency-Check, Trivy, SBOMs
- **DAST** (attacking the running app): OWASP ZAP
- and manual review, because design flaws (A06) rarely show up in a pattern.

`deep-scan.js` adds an LLM reviewer on top of the rules, which is closer to how AI-assisted code review tools work, but it is still no substitute for the tools and the manual review above.

Criticality weights: critical 10 · high 6 · medium 3 · low 1. The overall risk score (0-100) and grade (A-F) come from the total weighted points.

## License

MIT. Study material; use it to learn and to teach.
