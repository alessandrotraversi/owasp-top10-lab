# app/ · "Lab Notes" (intentionally vulnerable)

> [!WARNING]
> This app is vulnerable **on purpose**. Local use only, never deploy.

A small notes app: login, list and read notes, search, upload a file to S3, password reset and an admin page.

| Layer | What | Where |
|-------|------|-------|
| Front-end | plain HTML, CSS, JavaScript | `public/` |
| Back-end | Express API | `src/server.js` |
| Auth | home-made signed tokens | `src/auth.js` |
| Database | in-memory SQLite (`node:sqlite`) with seed data | `src/db.js` |
| Storage | S3 on LocalStack (fake AWS) | `src/storage.js` |
| Infra | Dockerfile + docker-compose (app + LocalStack) | `Dockerfile`, `docker-compose.yml` |

## API

| Method | Path | Flaw to find |
|--------|------|--------------|
| POST | `/api/login` | A07 no rate limit, A09 password logged, default admin |
| POST | `/api/reset-request` | A06 weak, leaked reset code |
| POST | `/api/reset-confirm` | A06 unlimited guesses |
| GET | `/api/notes` | ok (owner check is there, compare with the next one) |
| GET | `/api/notes/:id` | A01 IDOR |
| GET | `/api/search?q=` | A05 SQL injection |
| POST | `/api/preferences` | A08 prototype pollution |
| POST | `/api/upload?filename=` | A01 user-chosen key, A02 public-read ACL |
| GET | `/api/admin/users` | A01 no role check (+ A10 fail-open: works without a token) |

## Run

```bash
npm install && npm start        # Node 22.13+, http://127.0.0.1:3000 (no upload)
docker compose up --build       # app + LocalStack, upload works
```

Search the code for `[OWASP` to find every flaw with its explanation and fix.
