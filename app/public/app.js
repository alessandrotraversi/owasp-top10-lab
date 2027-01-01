// Front-end for Lab Notes. Plain JavaScript, no build step.
const $ = (id) => document.getElementById(id);

// [OWASP A07:2025 Authentication Failures] (client side)
// The token lives in localStorage, readable by any script on the page,
// so one XSS bug (see below) is enough to steal the session.
// Fix: use an HttpOnly, Secure, SameSite cookie.
let token = localStorage.getItem('token');

async function api(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, ...(options.headers || {}) },
  });
  return res.json();
}

function showApp(username) {
  $('login-box').classList.add('hidden');
  $('app-box').classList.remove('hidden');
  $('who').textContent = username;
  loadNotes();
}

async function loadNotes() {
  const notes = await api('/api/notes');
  $('notes').innerHTML = '';
  for (const n of notes) {
    const li = document.createElement('li');
    li.textContent = n.title;
    li.onclick = () => openNote(n.id);
    $('notes').appendChild(li);
  }
}

async function openNote(id) {
  const note = await api(`/api/notes/${id}`);
  // [OWASP A05:2025 Injection] – Cross-Site Scripting (XSS)
  // Note content is inserted as HTML. A note containing
  // <img src=x onerror=alert(document.domain)> runs script in every reader's browser.
  // Fix: use textContent, or sanitize with a library such as DOMPurify.
  $('note-view').innerHTML = `<h3>${note.title}</h3><p>${note.body}</p>`;
}

$('login-btn').onclick = async () => {
  const data = await api('/api/login', {
    method: 'POST',
    body: JSON.stringify({ username: $('username').value, password: $('password').value }),
  });
  if (data.token) {
    token = data.token;
    localStorage.setItem('token', token);
    showApp($('username').value);
  } else {
    alert(data.error);
  }
};

$('logout-btn').onclick = () => {
  localStorage.removeItem('token');
  location.reload();
};

$('reset-btn').onclick = async () => {
  const data = await api('/api/reset-request', { method: 'POST', body: JSON.stringify({ username: $('reset-user').value }) });
  $('reset-out').textContent = JSON.stringify(data, null, 2);
};

$('search-btn').onclick = async () => {
  const rows = await api(`/api/search?q=${encodeURIComponent($('q').value)}`);
  $('results').innerHTML = Array.isArray(rows)
    ? rows.map((r) => `<li><b>${r.title}</b>: ${r.body}</li>`).join('')
    : `<li>${JSON.stringify(rows)}</li>`;
};

$('upload-btn').onclick = async () => {
  const file = $('file').files[0];
  if (!file) return;
  const res = await fetch(`/api/upload?filename=${encodeURIComponent(file.name)}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': file.type || 'application/octet-stream' },
    body: file,
  });
  $('upload-out').textContent = JSON.stringify(await res.json(), null, 2);
};

$('admin-btn').onclick = async () => {
  $('admin-out').textContent = JSON.stringify(await api('/api/admin/users'), null, 2);
};

if (token) {
  try {
    const payload = JSON.parse(atob(token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/')));
    showApp(payload.username);
  } catch {
    localStorage.removeItem('token');
  }
}
