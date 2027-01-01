window.OWASP_REPORT = {
  "tool": "owasp-top10-lab mini scanner",
  "edition": "OWASP Top 10:2025",
  "generatedAt": "2027-01-01T15:19:26.559Z",
  "target": "../app",
  "filesScanned": 9,
  "rulesChecked": 30,
  "summary": {
    "total": 31,
    "bySeverity": {
      "critical": 6,
      "high": 10,
      "medium": 12,
      "low": 3
    },
    "points": 159,
    "score": 93,
    "grade": "F",
    "categoriesAffected": 10
  },
  "categories": [
    {
      "id": "A01",
      "name": "Broken Access Control",
      "summary": "Users can act outside their permissions: reading other people's data, reaching admin functions, changing resources they do not own.",
      "url": "https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/",
      "rating": "critical",
      "points": 22,
      "count": 3,
      "findings": [
        {
          "rule": "A01-ADMIN",
          "category": "A01",
          "title": "Admin route without a role check",
          "severity": "critical",
          "file": "src/server.js",
          "line": 135,
          "snippet": "app.get('/api/admin/users', requireAuth, (req, res) => {",
          "why": "The admin endpoint only requires a login, so every user (or a guest) gets admin data.",
          "fix": "Check req.user.role === \"admin\" (or use a dedicated authorization middleware) and return 403 otherwise.",
          "source": "rule"
        },
        {
          "rule": "A01-IDOR",
          "category": "A01",
          "title": "Record loaded by id without an ownership check (IDOR)",
          "severity": "high",
          "file": "src/server.js",
          "line": 80,
          "snippet": "const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);",
          "why": "Any logged-in user can read any note by changing the id in the URL.",
          "fix": "Add \"AND owner_id = ?\" with the current user id, or check ownership before returning.",
          "source": "rule"
        },
        {
          "rule": "A01-USER-KEY",
          "category": "A01",
          "title": "Storage key / path taken directly from user input",
          "severity": "high",
          "file": "src/server.js",
          "line": 127,
          "snippet": "const url = await saveFile(req.query.filename, req.body, req.headers['content-type']);",
          "why": "A user-chosen object key lets people overwrite or place files outside their own folder.",
          "fix": "Build the key server-side from the user id and a random UUID; allow-list file types.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A02",
      "name": "Security Misconfiguration",
      "summary": "Insecure defaults, open CORS, verbose errors, public storage, missing hardening.",
      "url": "https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/",
      "rating": "high",
      "points": 16,
      "count": 5,
      "findings": [
        {
          "rule": "A02-PUBLIC-ACL",
          "category": "A02",
          "title": "Uploaded objects are public (ACL public-read)",
          "severity": "high",
          "file": "src/storage.js",
          "line": 33,
          "snippet": "ACL: 'public-read',",
          "why": "Every file users upload can be downloaded by anyone who knows or guesses the URL.",
          "fix": "Keep the bucket private (Block Public Access) and serve files with short-lived presigned URLs.",
          "source": "rule"
        },
        {
          "rule": "A02-ROOT",
          "category": "A02",
          "title": "Container runs as root",
          "severity": "medium",
          "file": "Dockerfile",
          "line": 17,
          "snippet": "no USER instruction",
          "why": "A bug in the app gives the attacker root inside the container.",
          "fix": "Add \"USER node\" before CMD.",
          "source": "rule"
        },
        {
          "rule": "A02-CORS",
          "category": "A02",
          "title": "CORS allows every origin",
          "severity": "medium",
          "file": "src/server.js",
          "line": 21,
          "snippet": "res.setHeader('Access-Control-Allow-Origin', '*');",
          "why": "Any website can call the API from a visitor's browser.",
          "fix": "Allow-list the exact origins that need access.",
          "source": "rule"
        },
        {
          "rule": "A02-STACK",
          "category": "A02",
          "title": "Stack trace returned to the client",
          "severity": "medium",
          "file": "src/server.js",
          "line": 149,
          "snippet": "res.status(500).json({ error: err.message, stack: err.stack });",
          "why": "Internal paths, library versions and logic are disclosed to attackers.",
          "fix": "Log the detail server-side; return a generic message with a correlation id.",
          "source": "rule"
        },
        {
          "rule": "A02-POWERED-BY",
          "category": "A02",
          "title": "Missing security headers / X-Powered-By not disabled",
          "severity": "low",
          "file": "src/server.js",
          "line": 12,
          "snippet": "const app = express();",
          "why": "Default headers reveal the framework and no protective headers (CSP, HSTS, etc.) are set.",
          "fix": "app.disable(\"x-powered-by\") and add helmet() with a Content-Security-Policy.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A03",
      "name": "Software Supply Chain Failures",
      "summary": "Unpinned or unverified dependencies, base images and build steps that let untrusted code in.",
      "url": "https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/",
      "rating": "high",
      "points": 19,
      "count": 5,
      "findings": [
        {
          "rule": "A03-UNPINNED",
          "category": "A03",
          "title": "Dependency version not pinned (\"*\" or \"latest\")",
          "severity": "high",
          "file": "package.json",
          "line": 14,
          "snippet": "\"@aws-sdk/client-s3\": \"latest\",",
          "why": "Every install can pull a new, unreviewed version, including a hijacked one.",
          "fix": "Use exact or caret versions and commit package-lock.json.",
          "source": "rule"
        },
        {
          "rule": "A03-UNPINNED",
          "category": "A03",
          "title": "Dependency version not pinned (\"*\" or \"latest\")",
          "severity": "high",
          "file": "package.json",
          "line": 15,
          "snippet": "\"express\": \"*\"",
          "why": "Every install can pull a new, unreviewed version, including a hijacked one.",
          "fix": "Use exact or caret versions and commit package-lock.json.",
          "source": "rule"
        },
        {
          "rule": "A03-LATEST-IMAGE",
          "category": "A03",
          "title": "Base image uses the \"latest\" tag",
          "severity": "medium",
          "file": "Dockerfile",
          "line": 5,
          "snippet": "FROM node:latest",
          "why": "The base image can change between builds with no review.",
          "fix": "Pin a version (node:22.13-alpine) or, better, an image digest.",
          "source": "rule"
        },
        {
          "rule": "A03-NO-LOCK",
          "category": "A03",
          "title": "No lockfile committed",
          "severity": "medium",
          "file": "package.json",
          "line": 1,
          "snippet": "package-lock.json missing",
          "why": "Without a lockfile, builds are not reproducible and transitive dependencies can change silently.",
          "fix": "Commit package-lock.json and install with \"npm ci\".",
          "source": "rule"
        },
        {
          "rule": "A03-NPM-INSTALL",
          "category": "A03",
          "title": "\"npm install\" in the build instead of \"npm ci\"",
          "severity": "low",
          "file": "Dockerfile",
          "line": 9,
          "snippet": "RUN npm install",
          "why": "\"npm install\" may update versions; \"npm ci\" installs exactly what the lockfile says.",
          "fix": "RUN npm ci --omit=dev",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A04",
      "name": "Cryptographic Failures",
      "summary": "Weak algorithms, hard-coded keys, unsalted password hashes, sensitive data unprotected.",
      "url": "https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/",
      "rating": "critical",
      "points": 16,
      "count": 2,
      "findings": [
        {
          "rule": "A04-HARDCODED-SECRET",
          "category": "A04",
          "title": "Hard-coded secret in source code",
          "severity": "critical",
          "file": "src/auth.js",
          "line": 9,
          "snippet": "const TOKEN_SECRET = 'lab-hardcoded-signing-key';",
          "why": "Anyone with the repository can forge tokens or use the key.",
          "fix": "Read secrets from the environment or a secret manager; rotate the leaked one.",
          "source": "rule"
        },
        {
          "rule": "A04-WEAK-HASH",
          "category": "A04",
          "title": "Weak hash algorithm (MD5/SHA-1) used for passwords",
          "severity": "high",
          "file": "src/db.js",
          "line": 13,
          "snippet": "return crypto.createHash('md5').update(plain).digest('hex');",
          "why": "MD5 and SHA-1 are fast and broken; unsalted password hashes are cracked in seconds.",
          "fix": "Use argon2id, scrypt (crypto.scrypt) or bcrypt with a per-user salt.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A05",
      "name": "Injection",
      "summary": "Untrusted input reaches an interpreter: SQL, HTML/JS (XSS), shell, eval.",
      "url": "https://top10.owasp.org/2025/A05_2025-Injection/",
      "rating": "critical",
      "points": 16,
      "count": 2,
      "findings": [
        {
          "rule": "A05-SQLI",
          "category": "A05",
          "title": "SQL query built with string interpolation",
          "severity": "critical",
          "file": "src/server.js",
          "line": 90,
          "snippet": "const rows = db.prepare(`SELECT id, title, body FROM notes WHERE owner_id = ${req.user.id} AND title LIKE '%${q}%'`).all();",
          "why": "User input becomes part of the SQL: an attacker can read or change any data.",
          "fix": "Use parameterized queries (placeholders \"?\") for every value.",
          "source": "rule"
        },
        {
          "rule": "A05-XSS",
          "category": "A05",
          "title": "Untrusted data written with innerHTML (XSS)",
          "severity": "high",
          "file": "public/app.js",
          "line": 42,
          "snippet": "$('note-view').innerHTML = `<h3>${note.title}</h3><p>${note.body}</p>`;",
          "why": "HTML in a note or search result runs as script in the victim's browser.",
          "fix": "Use textContent / createElement, or sanitize with DOMPurify.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A06",
      "name": "Insecure Design",
      "summary": "Flaws in the flow itself (e.g. a weak password reset), not in one line of code.",
      "url": "https://top10.owasp.org/2025/A06_2025-Insecure_Design/",
      "rating": "critical",
      "points": 16,
      "count": 2,
      "findings": [
        {
          "rule": "A06-RESET-LEAK",
          "category": "A06",
          "title": "Password-reset secret returned in the API response",
          "severity": "critical",
          "file": "src/server.js",
          "line": 58,
          "snippet": "res.json({ message: 'reset code generated', resetCode });",
          "why": "Whoever asks for a reset gets the code: anyone can take over any account.",
          "fix": "Send the reset link only to the verified email; never return it to the caller.",
          "source": "rule"
        },
        {
          "rule": "A06-WEAK-RANDOM",
          "category": "A06",
          "title": "Security code generated with Math.random()",
          "severity": "high",
          "file": "src/server.js",
          "line": 56,
          "snippet": "const resetCode = String(Math.floor(Math.random() * 10000)).padStart(4, '0');",
          "why": "Math.random() is predictable and a 4-digit code has only 10,000 values.",
          "fix": "crypto.randomBytes(32) for tokens, with expiry and limited attempts.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A07",
      "name": "Authentication Failures",
      "summary": "Default or weak credentials, no brute-force protection, tokens that never expire or are stored unsafely.",
      "url": "https://top10.owasp.org/2025/A07_2025-Authentication_Failures/",
      "rating": "critical",
      "points": 19,
      "count": 4,
      "findings": [
        {
          "rule": "A07-DEFAULT-CREDS",
          "category": "A07",
          "title": "Default / trivial credentials shipped with the app",
          "severity": "critical",
          "file": "src/db.js",
          "line": 38,
          "snippet": "addUser.run('admin', hashPassword('admin'), 'admin');",
          "why": "Default passwords are the first thing attackers try.",
          "fix": "No default accounts; force a strong password at first setup.",
          "source": "rule"
        },
        {
          "rule": "A07-LOCALSTORAGE",
          "category": "A07",
          "title": "Session token stored in localStorage",
          "severity": "medium",
          "file": "public/app.js",
          "line": 52,
          "snippet": "localStorage.setItem('token', token);",
          "why": "Any script on the page (e.g. via XSS) can read and steal the session.",
          "fix": "Use an HttpOnly, Secure, SameSite cookie.",
          "source": "rule"
        },
        {
          "rule": "A07-NO-EXPIRY",
          "category": "A07",
          "title": "Session token without expiry",
          "severity": "medium",
          "file": "src/auth.js",
          "line": 11,
          "snippet": "function sign(payload) { ... }",
          "why": "A stolen token stays valid forever.",
          "fix": "Add an \"exp\" claim (e.g. 15 minutes) and refresh tokens.",
          "source": "rule"
        },
        {
          "rule": "A07-NO-RATE-LIMIT",
          "category": "A07",
          "title": "Login endpoint without rate limiting or lockout",
          "severity": "medium",
          "file": "src/server.js",
          "line": 27,
          "snippet": "app.post('/api/login', ...)",
          "why": "Unlimited password guessing (brute force, credential stuffing).",
          "fix": "Rate-limit by IP and account (e.g. express-rate-limit), add MFA for admins.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A08",
      "name": "Software or Data Integrity Failures",
      "summary": "Code or data trusted without verification: CDN scripts without SRI, unsafe merges/deserialization.",
      "url": "https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/",
      "rating": "high",
      "points": 9,
      "count": 2,
      "findings": [
        {
          "rule": "A08-PROTO-POLLUTION",
          "category": "A08",
          "title": "Recursive merge of untrusted data without __proto__ guard",
          "severity": "high",
          "file": "src/server.js",
          "line": 102,
          "snippet": "function merge(target, source) { for (const key in source) ... }",
          "why": "A payload with \"__proto__\" changes Object.prototype for the whole process.",
          "fix": "Validate input with a schema and skip __proto__, constructor and prototype keys.",
          "source": "rule"
        },
        {
          "rule": "A08-NO-SRI",
          "category": "A08",
          "title": "External script loaded without Subresource Integrity",
          "severity": "medium",
          "file": "public/index.html",
          "line": 12,
          "snippet": "<script src=\"https://cdn.jsdelivr.net/npm/dayjs@1/dayjs.min.js\"></script>",
          "why": "If the CDN or package is compromised, its code runs in your page.",
          "fix": "Add integrity=\"sha384-...\" crossorigin=\"anonymous\", or self-host a pinned copy.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A09",
      "name": "Security Logging and Alerting Failures",
      "summary": "Attacks are not logged or alerted on, or logs leak secrets.",
      "url": "https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/",
      "rating": "high",
      "points": 12,
      "count": 3,
      "findings": [
        {
          "rule": "A09-LOG-SECRETS",
          "category": "A09",
          "title": "Request body (with passwords) written to logs",
          "severity": "high",
          "file": "src/server.js",
          "line": 31,
          "snippet": "console.log('login attempt', req.body);",
          "why": "Passwords and personal data end up in plain text in log files.",
          "fix": "Log events and ids only; redact sensitive fields.",
          "source": "rule"
        },
        {
          "rule": "A09-NO-AUDIT",
          "category": "A09",
          "title": "Authentication failure not logged or alerted",
          "severity": "medium",
          "file": "src/auth.js",
          "line": 32,
          "snippet": "if (!user) return res.status(401).json({ error: 'invalid token' });",
          "why": "Brute-force and credential-stuffing attacks go unnoticed.",
          "fix": "Log failed logins (user, IP, time) and alert on spikes.",
          "source": "rule"
        },
        {
          "rule": "A09-NO-AUDIT",
          "category": "A09",
          "title": "Authentication failure not logged or alerted",
          "severity": "medium",
          "file": "src/server.js",
          "line": 42,
          "snippet": "return res.status(401).json({ error: 'wrong username or password' });",
          "why": "Brute-force and credential-stuffing attacks go unnoticed.",
          "fix": "Log failed logins (user, IP, time) and alert on spikes.",
          "source": "rule"
        }
      ]
    },
    {
      "id": "A10",
      "name": "Mishandling of Exceptional Conditions",
      "summary": "Errors that fail open, are swallowed silently or leak internals.",
      "url": "https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/",
      "rating": "critical",
      "points": 14,
      "count": 3,
      "findings": [
        {
          "rule": "A10-FAIL-OPEN",
          "category": "A10",
          "title": "Security check fails open on error",
          "severity": "critical",
          "file": "src/auth.js",
          "line": 35,
          "snippet": "} catch (e) {",
          "why": "When the token check throws, the request is let in as a guest instead of denied.",
          "fix": "Fail closed: any error in authentication or authorization must return 401/403.",
          "source": "rule"
        },
        {
          "rule": "A10-SWALLOWED",
          "category": "A10",
          "title": "Error silently swallowed",
          "severity": "medium",
          "file": "src/storage.js",
          "line": 21,
          "snippet": "await s3.send(new CreateBucketCommand({ Bucket: BUCKET })).catch(() => {});",
          "why": "Failures disappear: no log, no alert, confusing behaviour later.",
          "fix": "Log the error and handle it explicitly (retry, fail, alert).",
          "source": "rule"
        },
        {
          "rule": "A10-STACK-LEAK",
          "category": "A10",
          "title": "Generic error handler exposes error internals",
          "severity": "low",
          "file": "src/server.js",
          "line": 149,
          "snippet": "res.status(500).json({ error: err.message, stack: err.stack });",
          "why": "Raw error messages reveal implementation details and edge cases to probe.",
          "fix": "Map errors to safe, generic messages.",
          "source": "rule"
        }
      ]
    }
  ]
};
