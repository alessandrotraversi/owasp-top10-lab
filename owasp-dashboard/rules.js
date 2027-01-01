// Detection rules for the OWASP Top 10:2025.
//
// This is a teaching scanner: simple pattern and context checks, easy to read
// and extend. Real tools (Semgrep, CodeQL, npm audit, Trivy, ZAP) go much
// deeper. Each rule has:
//   id, category, title, severity (critical | high | medium | low)
//   files:  regex on the relative path the rule applies to
//   line:   regex tested on each code line (comment lines are skipped)
//   when:   optional (lines, i, file) => boolean, extra context check
//   fileCheck: optional (code, file, allFiles) => [{ line, snippet }] for file-level
//              rules; "code" is the file with comment lines blanked
//   why / fix: short explanation shown in the dashboard

const CATEGORIES = [
  { id: 'A01', name: 'Broken Access Control', slug: 'A01_2025-Broken_Access_Control',
    summary: 'Users can act outside their permissions: reading other people\'s data, reaching admin functions, changing resources they do not own.' },
  { id: 'A02', name: 'Security Misconfiguration', slug: 'A02_2025-Security_Misconfiguration',
    summary: 'Insecure defaults, open CORS, verbose errors, public storage, missing hardening.' },
  { id: 'A03', name: 'Software Supply Chain Failures', slug: 'A03_2025-Software_Supply_Chain_Failures',
    summary: 'Unpinned or unverified dependencies, base images and build steps that let untrusted code in.' },
  { id: 'A04', name: 'Cryptographic Failures', slug: 'A04_2025-Cryptographic_Failures',
    summary: 'Weak algorithms, hard-coded keys, unsalted password hashes, sensitive data unprotected.' },
  { id: 'A05', name: 'Injection', slug: 'A05_2025-Injection',
    summary: 'Untrusted input reaches an interpreter: SQL, HTML/JS (XSS), shell, eval.' },
  { id: 'A06', name: 'Insecure Design', slug: 'A06_2025-Insecure_Design',
    summary: 'Flaws in the flow itself (e.g. a weak password reset), not in one line of code.' },
  { id: 'A07', name: 'Authentication Failures', slug: 'A07_2025-Authentication_Failures',
    summary: 'Default or weak credentials, no brute-force protection, tokens that never expire or are stored unsafely.' },
  { id: 'A08', name: 'Software or Data Integrity Failures', slug: 'A08_2025-Software_or_Data_Integrity_Failures',
    summary: 'Code or data trusted without verification: CDN scripts without SRI, unsafe merges/deserialization.' },
  { id: 'A09', name: 'Security Logging and Alerting Failures', slug: 'A09_2025-Security_Logging_and_Alerting_Failures',
    summary: 'Attacks are not logged or alerted on, or logs leak secrets.' },
  { id: 'A10', name: 'Mishandling of Exceptional Conditions', slug: 'A10_2025-Mishandling_of_Exceptional_Conditions',
    summary: 'Errors that fail open, are swallowed silently or leak internals.' },
];

const JS = /\.(c|m)?js$/;
const SERVER_JS = /^src\/.*\.js$/;
const FRONT_JS = /^public\/.*\.js$/;
const HTML = /\.html?$/;

const isComment = (l) => /^\s*(\/\/|\*|\/\*|#|<!--)/.test(l);
// True if a code line (comments ignored) within the window around line i matches re.
const near = (lines, i, re, before = 3, after = 3) =>
  lines.slice(Math.max(0, i - before), i + after + 1).some((l) => !isComment(l) && re.test(l));

const RULES = [
  // ------------------------------------------------------------- A01 ---
  { id: 'A01-IDOR', category: 'A01', severity: 'high', files: SERVER_JS,
    title: 'Record loaded by id without an ownership check (IDOR)',
    line: /FROM\s+notes\s+WHERE\s+id\s*=\s*\?/i,
    when: (lines, i) => !/owner_id/.test(lines[i]),
    why: 'Any logged-in user can read any note by changing the id in the URL.',
    fix: 'Add "AND owner_id = ?" with the current user id, or check ownership before returning.' },
  { id: 'A01-ADMIN', category: 'A01', severity: 'critical', files: SERVER_JS,
    title: 'Admin route without a role check',
    line: /app\.(get|post|put|delete)\(\s*['"`]\/api\/admin/,
    when: (lines, i) => !near(lines, i, /role\s*[!=]==?\s*['"]admin/, 0, 8),
    why: 'The admin endpoint only requires a login, so every user (or a guest) gets admin data.',
    fix: 'Check req.user.role === "admin" (or use a dedicated authorization middleware) and return 403 otherwise.' },
  { id: 'A01-USER-KEY', category: 'A01', severity: 'high', files: JS,
    title: 'Storage key / path taken directly from user input',
    line: /saveFile\(\s*req\.(query|body|params)\./,
    why: 'A user-chosen object key lets people overwrite or place files outside their own folder.',
    fix: 'Build the key server-side from the user id and a random UUID; allow-list file types.' },

  // ------------------------------------------------------------- A02 ---
  { id: 'A02-CORS', category: 'A02', severity: 'medium', files: JS,
    title: 'CORS allows every origin',
    line: /Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]/,
    why: 'Any website can call the API from a visitor\'s browser.',
    fix: 'Allow-list the exact origins that need access.' },
  { id: 'A02-STACK', category: 'A02', severity: 'medium', files: SERVER_JS,
    title: 'Stack trace returned to the client',
    line: /stack:\s*err\.stack|res\.\w+\(.*err\.stack/,
    why: 'Internal paths, library versions and logic are disclosed to attackers.',
    fix: 'Log the detail server-side; return a generic message with a correlation id.' },
  { id: 'A02-PUBLIC-ACL', category: 'A02', severity: 'high', files: JS,
    title: 'Uploaded objects are public (ACL public-read)',
    line: /ACL:\s*['"]public-read/,
    why: 'Every file users upload can be downloaded by anyone who knows or guesses the URL.',
    fix: 'Keep the bucket private (Block Public Access) and serve files with short-lived presigned URLs.' },
  { id: 'A02-POWERED-BY', category: 'A02', severity: 'low', files: /^src\/server\.js$/,
    title: 'Missing security headers / X-Powered-By not disabled',
    fileCheck: (text) => (/express\(\)/.test(text) && !/disable\(['"]x-powered-by['"]\)|helmet/.test(text))
      ? [{ line: lineOf(text, /express\(\)/), snippet: 'const app = express();' }] : [],
    why: 'Default headers reveal the framework and no protective headers (CSP, HSTS, etc.) are set.',
    fix: 'app.disable("x-powered-by") and add helmet() with a Content-Security-Policy.' },
  { id: 'A02-ROOT', category: 'A02', severity: 'medium', files: /(^|\/)Dockerfile$/,
    title: 'Container runs as root',
    fileCheck: (text) => (!/^\s*USER\s+/m.test(text))
      ? [{ line: lineOf(text, /^CMD/m), snippet: 'no USER instruction' }] : [],
    why: 'A bug in the app gives the attacker root inside the container.',
    fix: 'Add "USER node" before CMD.' },

  // ------------------------------------------------------------- A03 ---
  { id: 'A03-UNPINNED', category: 'A03', severity: 'high', files: /(^|\/)package\.json$/,
    title: 'Dependency version not pinned ("*" or "latest")',
    line: /"[^"]+"\s*:\s*"(\*|latest)"/,
    why: 'Every install can pull a new, unreviewed version, including a hijacked one.',
    fix: 'Use exact or caret versions and commit package-lock.json.' },
  { id: 'A03-NO-LOCK', category: 'A03', severity: 'medium', files: /^package\.json$/,
    title: 'No lockfile committed',
    fileCheck: (text, file, allFiles) => allFiles.some((f) => /package-lock\.json$|yarn\.lock$|pnpm-lock\.yaml$/.test(f))
      ? [] : [{ line: 1, snippet: 'package-lock.json missing' }],
    why: 'Without a lockfile, builds are not reproducible and transitive dependencies can change silently.',
    fix: 'Commit package-lock.json and install with "npm ci".' },
  { id: 'A03-LATEST-IMAGE', category: 'A03', severity: 'medium', files: /(^|\/)Dockerfile$/,
    title: 'Base image uses the "latest" tag',
    line: /^FROM\s+\S+:latest/,
    why: 'The base image can change between builds with no review.',
    fix: 'Pin a version (node:22.13-alpine) or, better, an image digest.' },
  { id: 'A03-NPM-INSTALL', category: 'A03', severity: 'low', files: /(^|\/)Dockerfile$/,
    title: '"npm install" in the build instead of "npm ci"',
    line: /^RUN\s+npm\s+install/,
    why: '"npm install" may update versions; "npm ci" installs exactly what the lockfile says.',
    fix: 'RUN npm ci --omit=dev' },

  // ------------------------------------------------------------- A04 ---
  { id: 'A04-WEAK-HASH', category: 'A04', severity: 'high', files: JS,
    title: 'Weak hash algorithm (MD5/SHA-1) used for passwords',
    line: /createHash\(\s*['"](md5|sha1)['"]/i,
    why: 'MD5 and SHA-1 are fast and broken; unsalted password hashes are cracked in seconds.',
    fix: 'Use argon2id, scrypt (crypto.scrypt) or bcrypt with a per-user salt.' },
  { id: 'A04-HARDCODED-SECRET', category: 'A04', severity: 'critical', files: JS,
    title: 'Hard-coded secret in source code',
    line: /(SECRET|secret|API_KEY|apiKey|PRIVATE_KEY)\w*\s*=\s*['"][^'"]{8,}['"]/,
    why: 'Anyone with the repository can forge tokens or use the key.',
    fix: 'Read secrets from the environment or a secret manager; rotate the leaked one.' },

  // ------------------------------------------------------------- A05 ---
  { id: 'A05-SQLI', category: 'A05', severity: 'critical', files: JS,
    title: 'SQL query built with string interpolation',
    line: /(SELECT|INSERT|UPDATE|DELETE)\b[^;]*(\$\{|['"]\s*\+\s*\w)/i,
    why: 'User input becomes part of the SQL: an attacker can read or change any data.',
    fix: 'Use parameterized queries (placeholders "?") for every value.' },
  { id: 'A05-XSS', category: 'A05', severity: 'high', files: FRONT_JS,
    title: 'Untrusted data written with innerHTML (XSS)',
    line: /\.innerHTML\s*=\s*(`[^`]*\$\{|[^'"`;]*\.map\()/,
    why: 'HTML in a note or search result runs as script in the victim\'s browser.',
    fix: 'Use textContent / createElement, or sanitize with DOMPurify.' },
  { id: 'A05-EVAL', category: 'A05', severity: 'critical', files: JS,
    title: 'eval() or new Function() on dynamic input',
    line: /\beval\(|new\s+Function\(/,
    why: 'Arbitrary code execution.',
    fix: 'Never evaluate strings; parse data with JSON.parse and validate it.' },

  // ------------------------------------------------------------- A06 ---
  { id: 'A06-WEAK-RANDOM', category: 'A06', severity: 'high', files: SERVER_JS,
    title: 'Security code generated with Math.random()',
    line: /Math\.random\(\)/,
    why: 'Math.random() is predictable and a 4-digit code has only 10,000 values.',
    fix: 'crypto.randomBytes(32) for tokens, with expiry and limited attempts.' },
  { id: 'A06-RESET-LEAK', category: 'A06', severity: 'critical', files: SERVER_JS,
    title: 'Password-reset secret returned in the API response',
    line: /res\.(json|send)\(.*reset[A-Z_]?[a-z]*[Cc]ode/,
    why: 'Whoever asks for a reset gets the code: anyone can take over any account.',
    fix: 'Send the reset link only to the verified email; never return it to the caller.' },

  // ------------------------------------------------------------- A07 ---
  { id: 'A07-DEFAULT-CREDS', category: 'A07', severity: 'critical', files: SERVER_JS,
    title: 'Default / trivial credentials shipped with the app',
    line: /(hash\w*|md5)\(\s*['"](admin|root|password|123456|changeme)['"]\s*\)/i,
    why: 'Default passwords are the first thing attackers try.',
    fix: 'No default accounts; force a strong password at first setup.' },
  { id: 'A07-NO-RATE-LIMIT', category: 'A07', severity: 'medium', files: SERVER_JS,
    title: 'Login endpoint without rate limiting or lockout',
    fileCheck: (text) => (/\/api\/login/.test(text) && !/rate.?limit|lockout|attempts/i.test(text))
      ? [{ line: lineOf(text, /\/api\/login/), snippet: "app.post('/api/login', ...)" }] : [],
    why: 'Unlimited password guessing (brute force, credential stuffing).',
    fix: 'Rate-limit by IP and account (e.g. express-rate-limit), add MFA for admins.' },
  { id: 'A07-NO-EXPIRY', category: 'A07', severity: 'medium', files: JS,
    title: 'Session token without expiry',
    fileCheck: (text) => (/function\s+sign\s*\(/.test(text) && !/\bexp\b/.test(text))
      ? [{ line: lineOf(text, /function\s+sign\s*\(/), snippet: 'function sign(payload) { ... }' }] : [],
    why: 'A stolen token stays valid forever.',
    fix: 'Add an "exp" claim (e.g. 15 minutes) and refresh tokens.' },
  { id: 'A07-LOCALSTORAGE', category: 'A07', severity: 'medium', files: FRONT_JS,
    title: 'Session token stored in localStorage',
    line: /localStorage\.setItem\(\s*['"]token/,
    why: 'Any script on the page (e.g. via XSS) can read and steal the session.',
    fix: 'Use an HttpOnly, Secure, SameSite cookie.' },

  // ------------------------------------------------------------- A08 ---
  { id: 'A08-NO-SRI', category: 'A08', severity: 'medium', files: HTML,
    title: 'External script loaded without Subresource Integrity',
    line: /<script[^>]+src=["']https?:\/\//i,
    when: (lines, i) => !/integrity=/.test(lines[i]),
    why: 'If the CDN or package is compromised, its code runs in your page.',
    fix: 'Add integrity="sha384-..." crossorigin="anonymous", or self-host a pinned copy.' },
  { id: 'A08-PROTO-POLLUTION', category: 'A08', severity: 'high', files: JS,
    title: 'Recursive merge of untrusted data without __proto__ guard',
    fileCheck: (text) => (/function\s+merge\s*\(/.test(text) && /for\s*\(\s*const\s+\w+\s+in\s+/.test(text)
      && !/__proto__['"`]?\s*(===|!==|\))|hasOwn/.test(text))
      ? [{ line: lineOf(text, /function\s+merge\s*\(/), snippet: 'function merge(target, source) { for (const key in source) ... }' }] : [],
    why: 'A payload with "__proto__" changes Object.prototype for the whole process.',
    fix: 'Validate input with a schema and skip __proto__, constructor and prototype keys.' },

  // ------------------------------------------------------------- A09 ---
  { id: 'A09-LOG-SECRETS', category: 'A09', severity: 'high', files: SERVER_JS,
    title: 'Request body (with passwords) written to logs',
    line: /console\.(log|info|debug)\([^)]*req\.body/,
    why: 'Passwords and personal data end up in plain text in log files.',
    fix: 'Log events and ids only; redact sensitive fields.' },
  { id: 'A09-NO-AUDIT', category: 'A09', severity: 'medium', files: SERVER_JS,
    title: 'Authentication failure not logged or alerted',
    line: /status\(401\)/,
    when: (lines, i) => !near(lines, i, /(console|logger|log)\.(warn|error|info|log)\(/, 2, 0),
    why: 'Brute-force and credential-stuffing attacks go unnoticed.',
    fix: 'Log failed logins (user, IP, time) and alert on spikes.' },

  // ------------------------------------------------------------- A10 ---
  { id: 'A10-FAIL-OPEN', category: 'A10', severity: 'critical', files: JS,
    title: 'Security check fails open on error',
    line: /\}\s*catch\s*\(\s*\w*\s*\)\s*\{/,
    when: (lines, i) => near(lines, i, /next\(\s*\)/, 0, 8) && near(lines, i, /req\.user\s*=/, 0, 8),
    why: 'When the token check throws, the request is let in as a guest instead of denied.',
    fix: 'Fail closed: any error in authentication or authorization must return 401/403.' },
  { id: 'A10-SWALLOWED', category: 'A10', severity: 'medium', files: JS,
    title: 'Error silently swallowed',
    line: /\.catch\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}\s*\)|catch\s*(\(\s*\w*\s*\))?\s*\{\s*\}/,
    why: 'Failures disappear: no log, no alert, confusing behaviour later.',
    fix: 'Log the error and handle it explicitly (retry, fail, alert).' },
  { id: 'A10-STACK-LEAK', category: 'A10', severity: 'low', files: SERVER_JS,
    title: 'Generic error handler exposes error internals',
    line: /error:\s*err\.message/,
    why: 'Raw error messages reveal implementation details and edge cases to probe.',
    fix: 'Map errors to safe, generic messages.' },
];

function lineOf(text, re) {
  const idx = text.split('\n').findIndex((l) => re.test(l));
  return idx === -1 ? 1 : idx + 1;
}

module.exports = { CATEGORIES, RULES, isComment };
