// A tiny home-made token system (like a simplified JWT).
// Home-made auth is itself a classic mistake: use a well-tested library.
const crypto = require('node:crypto');

// [OWASP A04:2025 Cryptographic Failures]
// The signing secret is hard-coded and committed to Git.
// Anyone who reads the repo can forge tokens for any user.
// Fix: load it from a secret manager or environment variable, and rotate it.
const TOKEN_SECRET = 'lab-hardcoded-signing-key';

function sign(payload) {
  // [OWASP A07:2025 Authentication Failures]
  // The token has no expiry ("exp"), so a stolen token works forever.
  // Fix: add a short expiry and check it in verify().
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const mac = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  return `${body}.${mac}`;
}

function verify(token) {
  const [body, mac] = token.split('.');
  if (!body || !mac) throw new Error('malformed token');
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  if (mac !== expected) return null;
  return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
}

function requireAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    const user = verify(token);
    if (!user) return res.status(401).json({ error: 'invalid token' });
    req.user = user;
    next();
  } catch (e) {
    // [OWASP A10:2025 Mishandling of Exceptional Conditions]
    // FAIL-OPEN: when the token is missing or malformed, verify() throws,
    // and instead of denying access we let the request in as a guest.
    // Fix: fail closed. Any error in a security check must mean "deny".
    req.user = { id: 0, username: 'guest', role: 'user' };
    next();
  }
}

module.exports = { sign, verify, requireAuth };
