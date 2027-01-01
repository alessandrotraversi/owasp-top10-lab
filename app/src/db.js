// In-memory SQLite database (built into Node 22.13+, no extra package).
// Data is recreated on every start, so you can break things freely.
const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');

const db = new DatabaseSync(':memory:');

// [OWASP A04:2025 Cryptographic Failures]
// Passwords are hashed with MD5 and no salt. MD5 is fast and broken:
// identical passwords give identical hashes and rainbow tables crack them.
// Fix: use a slow, salted password hash (argon2id, scrypt or bcrypt).
function hashPassword(plain) {
  return crypto.createHash('md5').update(plain).digest('hex');
}

db.exec(`
  CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT,
    reset_code TEXT
  );
  CREATE TABLE notes (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER,
    title TEXT,
    body TEXT
  );
`);

const addUser = db.prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?)');
addUser.run('alice', hashPassword('alice-lab-pass'), 'user');
addUser.run('bob', hashPassword('bob-lab-pass'), 'user');
// [OWASP A07:2025 Authentication Failures]
// A default administrator with a guessable password ships with the app.
// Fix: no default accounts; force the first admin to set a strong password.
addUser.run('admin', hashPassword('admin'), 'admin');

const addNote = db.prepare('INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)');
addNote.run(1, 'Shopping list', 'Milk, coffee, <b>bread</b>');
addNote.run(1, 'Alice private diary', 'Only Alice should ever read this note.');
addNote.run(2, 'Bob ideas', 'Try the search box with:  %\' OR 1=1 --');
addNote.run(3, 'Admin only', 'Fake internal note: the admin panel is at /api/admin/users');

module.exports = { db, hashPassword };
