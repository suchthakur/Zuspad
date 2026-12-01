"""Private Notes API: accounts, bearer sessions, private CRUD notes, and JSON logs."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

SERVICE = os.getenv("SERVICE_NAME", "private-notes-api")
ENV = os.getenv("APP_ENV", "production")
DATABASE_PATH = os.getenv("DATABASE_PATH", "./data/notes.db")
SECURITY_LOG_FILE = os.getenv("SECURITY_LOG_FILE", "./data/security.log")
SESSION_TTL_SECONDS = int(os.getenv("SESSION_TTL_SECONDS", str(60 * 60 * 24 * 7)))
PBKDF2_ITERATIONS = 600_000


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "service": SERVICE,
            "env": ENV,
            "event": getattr(record, "event", record.getMessage()),
        }
        standard = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}
        for key, value in record.__dict__.items():
            if key not in standard and key not in {"event", "password", "token", "note_text", "authorization"}:
                data[key] = value
        if record.exc_info:
            data["error_type"] = record.exc_info[0].__name__ if record.exc_info[0] else "Error"
        return json.dumps(data, default=str)


def setup_logging() -> None:
    log_path = Path(SECURITY_LOG_FILE)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    app_handler = logging.StreamHandler(sys.stdout)
    app_handler.setFormatter(JsonFormatter())
    app_log = logging.getLogger("app")
    app_log.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
    if not app_log.handlers:
        app_log.addHandler(app_handler)
    app_log.propagate = False

    security_handler = logging.FileHandler(log_path)
    security_handler.setFormatter(JsonFormatter())
    security_log = logging.getLogger("security")
    security_log.setLevel(logging.INFO)
    if not security_log.handlers:
        security_log.addHandler(security_handler)
    security_log.propagate = False


setup_logging()
app_log = logging.getLogger("app")
security_log = logging.getLogger("security")


def connect_db() -> sqlite3.Connection:
    path = Path(DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    with closing(connect_db()) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions(user_id);
            CREATE TABLE IF NOT EXISTS notes (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 2000),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS notes_user_id_idx ON notes(user_id, created_at);
        """)


from contextlib import closing


app = FastAPI(
    title="Private Notes API",
    version="1.0.0",
    description="An API for private user notes. Interactive API docs are available at /docs.",
)

allowed_origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "").split(",") if x.strip()]
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )


@app.on_event("startup")
def startup() -> None:
    init_db()
    app_log.info("service started", extra={"event": "service.started"})


class Credentials(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)


class NoteIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    text: str = Field(min_length=1, max_length=2000)


class NoteUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    text: str = Field(min_length=1, max_length=2000)


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def security_event(request: Request, event: str, outcome: str, user_id: str | None = None, **details: Any) -> None:
    security_log.info(event, extra={
        "event": event,
        "outcome": outcome,
        "request_id": getattr(request.state, "request_id", None),
        "user_id": user_id,
        "source_ip": request.client.host if request.client else None,
        "method": request.method,
        "path": request.url.path,
        **details,
    })


def current_user(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        security_event(request, "access.denied", "denied", reason="missing_bearer_token")
        raise HTTPException(status_code=401, detail="Log in first")
    token_digest = hash_token(token.strip())
    with closing(connect_db()) as db:
        row = db.execute(
            "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?",
            (token_digest,),
        ).fetchone()
        if row is None:
            security_event(request, "access.denied", "denied", reason="invalid_session")
            raise HTTPException(status_code=401, detail="Invalid session")
        if row["expires_at"] <= int(time.time()):
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest,))
            db.commit()
            security_event(request, "access.denied", "denied", user_id=row["user_id"], reason="expired_session")
            raise HTTPException(status_code=401, detail="Session expired; log in again")
        return str(row["user_id"])


@app.middleware("http")
async def request_logging(request: Request, call_next):
    request.state.request_id = request.headers.get("x-request-id") or f"req_{uuid.uuid4().hex[:12]}"
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        app_log.exception("request failed", extra={
            "event": "request.failed",
            "request_id": request.state.request_id,
            "method": request.method,
            "path": request.url.path,
        })
        raise
    app_log.info("request completed", extra={
        "event": "request.completed",
        "request_id": request.state.request_id,
        "method": request.method,
        "path": request.url.path,
        "status": response.status_code,
        "duration_ms": round((time.perf_counter() - started) * 1000),
    })
    response.headers["x-request-id"] = request.state.request_id
    response.headers["x-content-type-options"] = "nosniff"
    response.headers["cache-control"] = "no-store"
    return response


@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception):
    app_log.error("unhandled error", extra={
        "event": "error.unhandled",
        "request_id": getattr(request.state, "request_id", None),
        "path": request.url.path,
        "error_type": type(exc).__name__,
    })
    return JSONResponse(status_code=500, content={"detail": "Something went wrong"})

from fastapi.responses import FileResponse

@app.get("/", include_in_schema=False)
def serve_ui():
    return FileResponse("index.html")

@app.get("/health")
def health():
    return {"status": "ok", "service": SERVICE}


@app.post("/register", status_code=201)
def register(body: Credentials, request: Request):
    email = body.email.lower()
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    salt = secrets.token_bytes(16)
    user_id = f"u_{uuid.uuid4().hex}"
    try:
        with closing(connect_db()) as db:
            db.execute(
                "INSERT INTO users (id, email, salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (user_id, email, salt, hash_password(body.password, salt), utc_now()),
            )
            db.commit()
    except sqlite3.IntegrityError:
        security_event(request, "auth.register", "failure", reason="duplicate_account")
        raise HTTPException(status_code=409, detail="Account already exists")
    security_event(request, "auth.register", "success", user_id=user_id)
    return {"user_id": user_id, "message": "Account created"}


@app.post("/login")
def login(body: Credentials, request: Request):
    email = body.email.lower()
    with closing(connect_db()) as db:
        user = db.execute("SELECT id, salt, password_hash FROM users WHERE email = ?", (email,)).fetchone()
        if user is None:
            # Keep the failure path computationally similar without storing or logging the password.
            hash_password(body.password, b"0" * 16)
            security_event(request, "auth.login", "failure", reason="invalid_credentials")
            raise HTTPException(status_code=401, detail="Wrong email or password")
        candidate = hash_password(body.password, user["salt"])
        if not hmac.compare_digest(candidate, user["password_hash"]):
            security_event(request, "auth.login", "failure", user_id=user["id"], reason="invalid_credentials")
            raise HTTPException(status_code=401, detail="Wrong email or password")
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (hash_token(token), user["id"], int(time.time()) + SESSION_TTL_SECONDS, utc_now()),
        )
        db.commit()
    security_event(request, "auth.login", "success", user_id=user["id"])
    return {"token_type": "bearer", "access_token": token, "expires_in": SESSION_TTL_SECONDS}


@app.post("/logout")
def logout(request: Request, user_id: str = Depends(current_user)):
    token = request.headers.get("authorization", "").split(" ", 1)[1].strip()
    with closing(connect_db()) as db:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))
        db.commit()
    security_event(request, "auth.logout", "success", user_id=user_id)
    return {"ok": True}


@app.post("/notes", status_code=201)
def add_note(body: NoteIn, request: Request, user_id: str = Depends(current_user)):
    note_id = f"n_{uuid.uuid4().hex}"
    now = utc_now()
    with closing(connect_db()) as db:
        db.execute(
            "INSERT INTO notes (id, user_id, text, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (note_id, user_id, body.text, now, now),
        )
        count = db.execute("SELECT COUNT(*) FROM notes WHERE user_id = ?", (user_id,)).fetchone()[0]
        db.commit()
    app_log.info("note created", extra={"event": "note.created", "request_id": request.state.request_id, "user_id": user_id, "note_count": count})
    return {"id": note_id, "created_at": now}


@app.get("/notes")
def list_notes(user_id: str = Depends(current_user)):
    with closing(connect_db()) as db:
        rows = db.execute(
            "SELECT id, text, created_at, updated_at FROM notes WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
    return {"notes": [dict(row) for row in rows]}


@app.patch("/notes/{note_id}")
def update_note(note_id: str, body: NoteUpdate, request: Request, user_id: str = Depends(current_user)):
    with closing(connect_db()) as db:
        result = db.execute(
            "UPDATE notes SET text = ?, updated_at = ? WHERE id = ? AND user_id = ?",
            (body.text, utc_now(), note_id, user_id),
        )
        db.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Note not found")
    app_log.info("note updated", extra={"event": "note.updated", "request_id": request.state.request_id, "user_id": user_id})
    return {"ok": True, "id": note_id}


@app.delete("/notes/{note_id}", status_code=204)
def delete_note(note_id: str, request: Request, user_id: str = Depends(current_user)):
    with closing(connect_db()) as db:
        result = db.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id))
        db.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Note not found")
    app_log.info("note deleted", extra={"event": "note.deleted", "request_id": request.state.request_id, "user_id": user_id})
    return Response(status_code=204)
