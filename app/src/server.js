// "Lab Notes": a small notes app with login, search, file upload and an
// admin page. Every security flaw in here is ON PURPOSE and is marked with
// a comment like [OWASP A0X:2025 ...] plus a "Fix:" hint.
//
// WARNING: run it only on your own machine. Never deploy it.
const path = require('node:path');
const express = require('express');
const { db, hashPassword } = require('./db');
const { sign, requireAuth } = require('./auth');
const { ensureBucket, saveFile } = require('./storage');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));

// [OWASP A02:2025 Security Misconfiguration]
// CORS open to every origin, and Express still sends "X-Powered-By".
// Fix: allow only your own origins, and call app.disable('x-powered-by')
// (or use the helmet package for sensible security headers).
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  next();
});

// ---------------------------------------------------------------- login ---
app.post('/api/login', (req, res) => {
  // [OWASP A09:2025 Security Logging and Alerting Failures]
  // The whole body is logged, so passwords end up in plain text in the logs.
  // Fix: never log secrets; log the event (user, IP, result) instead.
  console.log('login attempt', req.body);

  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  // [OWASP A07:2025 Authentication Failures]
  // No rate limit and no lockout: an attacker can try millions of passwords.
  // Fix: rate-limit by IP and account, add MFA for sensitive accounts.
  if (!user || user.password !== hashPassword(password || '')) {
    // [OWASP A09:2025 Security Logging and Alerting Failures]
    // Failed logins are not recorded, so a brute-force attack is invisible.
    return res.status(401).json({ error: 'wrong username or password' });
  }
  res.json({ token: sign({ id: user.id, username: user.username, role: user.role }) });
});

// ------------------------------------------------------- password reset ---
app.post('/api/reset-request', (req, res) => {
  const { username } = req.body || {};
  // [OWASP A06:2025 Insecure Design]
  // The reset code is 4 digits from Math.random(), never expires, allows
  // unlimited guesses and is even returned in the response "for testing".
  // This is a design flaw: no amount of clean code fixes a bad flow.
  // Fix: long random token from crypto.randomBytes, sent by email only,
  // short expiry, single use, limited attempts.
  const resetCode = String(Math.floor(Math.random() * 10000)).padStart(4, '0');
  db.prepare('UPDATE users SET reset_code = ? WHERE username = ?').run(resetCode, username);
  res.json({ message: 'reset code generated', resetCode });
});

app.post('/api/reset-confirm', (req, res) => {
  const { username, code, newPassword } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || user.reset_code !== code) return res.status(400).json({ error: 'bad code' });
  db.prepare('UPDATE users SET password = ?, reset_code = NULL WHERE id = ?')
    .run(hashPassword(newPassword), user.id);
  res.json({ message: 'password changed' });
});

// ---------------------------------------------------------------- notes ---
app.get('/api/notes', requireAuth, (req, res) => {
  res.json(db.prepare('SELECT id, title FROM notes WHERE owner_id = ?').all(req.user.id));
});

app.get('/api/notes/:id', requireAuth, (req, res) => {
  // [OWASP A01:2025 Broken Access Control]
  // IDOR: the note is loaded by id only. Change the id in the URL and you
  // read other people's notes.
  // Fix: WHERE id = ? AND owner_id = ?  (always check ownership server-side).
  const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
  if (!note) return res.status(404).json({ error: 'not found' });
  res.json(note);
});

app.get('/api/search', requireAuth, (req, res) => {
  const q = req.query.q || '';
  // [OWASP A05:2025 Injection]
  // SQL built by string concatenation. Try:  %' OR 1=1 --
  // Fix: parameterized query:  db.prepare('... LIKE ?').all(`%${q}%`)
  const rows = db.prepare(`SELECT id, title, body FROM notes WHERE owner_id = ${req.user.id} AND title LIKE '%${q}%'`).all();
  res.json(rows);
});

// ----------------------------------------------------------- preferences ---
// [OWASP A08:2025 Software or Data Integrity Failures]
// Untrusted JSON from the client is deep-merged into a server object with no
// validation and no integrity check. Sending {"__proto__": {"isAdmin": true}}
// pollutes Object.prototype for the whole process (prototype pollution).
// Fix: validate against a schema, block __proto__/constructor/prototype keys,
// and sign data you expect to get back unchanged.
const userPrefs = {};
function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      target[key] = target[key] || {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.post('/api/preferences', requireAuth, (req, res) => {
  userPrefs[req.user.id] = merge(userPrefs[req.user.id] || {}, req.body);
  res.json({ saved: userPrefs[req.user.id], pollutedCheck: ({}).isAdmin === true });
});

// ---------------------------------------------------------------- upload ---
app.post('/api/upload', requireAuth, express.raw({ type: '*/*', limit: '2mb' }), async (req, res, next) => {
  try {
    // [OWASP A01:2025 Broken Access Control]
    // The S3 key comes straight from the user: "../" or another user's
    // folder name lets you overwrite files that are not yours.
    // No file-type check either. Fix: generate the key server-side
    // (e.g. `${req.user.id}/${crypto.randomUUID()}`) and allow-list types.
    const url = await saveFile(req.query.filename, req.body, req.headers['content-type']);
    res.json({ url });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------- admin ---
app.get('/api/admin/users', requireAuth, (req, res) => {
  // [OWASP A01:2025 Broken Access Control]
  // Only checks that you are logged in, never that you are an admin.
  // Because of the fail-open bug in auth.js you do not even need to log in.
  // Fix: if (req.user.role !== 'admin') return res.status(403).end();
  res.json(db.prepare('SELECT id, username, password, role FROM users').all());
});

// ---------------------------------------------------------------- errors ---
app.use((err, req, res, next) => {
  // [OWASP A02:2025 Security Misconfiguration] + [A10:2025]
  // The full stack trace goes to the client: internal paths, library
  // versions and logic are leaked to attackers.
  // Fix: log the detail server-side, return a generic message and an id.
  res.status(500).json({ error: err.message, stack: err.stack });
});

const PORT = Number(process.env.PORT || 3000);
// Bound to localhost by default so the lab is not reachable from your network.
const HOST = process.env.HOST || '127.0.0.1';

ensureBucket().finally(() => {
  app.listen(PORT, HOST, () => {
    console.log(`Lab Notes (intentionally vulnerable) on http://${HOST}:${PORT}`);
  });
});
