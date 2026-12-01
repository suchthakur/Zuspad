# Private Notes API

A deployable FastAPI service for account registration, bearer-token login, and per-user private notes. Data persists in SQLite; a persistent disk is required when deploying this SQLite configuration.

## Run locally (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:DATABASE_PATH = ".\data\notes.db"
$env:SECURITY_LOG_FILE = ".\data\security.log"
uvicorn main:app --reload
```

Open `http://127.0.0.1:8000/docs` for interactive API testing.

## Deploy on Render

1. Put `main.py`, `requirements.txt`, `Dockerfile`, and `render.yaml` in a GitHub repository.
2. In Render, choose **New → Blueprint**, connect the repository, and apply the blueprint.
3. The blueprint provisions a web service and a 1 GB persistent disk at `/var/data`. A paid Render plan is required for persistent disks; check current pricing before deployment.
4. Set `CORS_ORIGINS` to the exact origins of your future frontend, comma-separated. If you only use the API directly, leave it blank.
5. Deploy. Your API base URL will be shown by Render; check `/health` and open `/docs`.

## API endpoints

- `GET /health` — health check
- `POST /register` — JSON `{ "email": "you@example.com", "password": "at-least-12-characters" }`
- `POST /login` — same JSON; returns `access_token`
- `POST /logout` — requires `Authorization: Bearer <token>`
- `POST /notes` — requires bearer token; JSON `{ "text": "A private note" }`
- `GET /notes` — lists only the authenticated user's notes
- `PATCH /notes/{note_id}` — updates one of that user's notes
- `DELETE /notes/{note_id}` — deletes one of that user's notes

## Security and logging notes

- Passwords are salted and hashed with PBKDF2-HMAC-SHA256; raw passwords are never stored.
- Only SHA-256 digests of session tokens are stored; the raw token is returned once at login.
- Sessions expire after seven days by default. Change `SESSION_TTL_SECONDS` to adjust this.
- Every note query is scoped to the authenticated user. Note text, passwords, and bearer tokens are not written to logs.
- Application logs are JSON lines on stdout. Authentication/access events are JSON lines in `security.log`.
- This is a starter service, not a security-audited vault. Use HTTPS, keep the host and dependencies updated, restrict CORS, protect backups/logs, and add rate limiting, monitoring, and a tested backup/restore process before storing highly sensitive information or opening it to the public.
