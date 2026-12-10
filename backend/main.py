from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import secrets
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from operations import create_database_backup, send_email

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("permitflow")
BASE = Path(__file__).resolve().parent
FRONTEND = BASE.parent / "frontend"
load_dotenv(BASE / ".env", encoding="utf-8-sig")
DB_PATH = Path(os.getenv("PERMITFLOW_DB_PATH", str(BASE / "permitflow.db")))
ADMIN_USERNAME = os.getenv("PERMITFLOW_ADMIN_USERNAME", "").strip()
ADMIN_PASSWORD = os.getenv("PERMITFLOW_ADMIN_PASSWORD", "")
SESSION_SECRET = os.getenv("PERMITFLOW_SECRET_KEY") or secrets.token_urlsafe(32)
PUBLIC_URL = os.getenv("PERMITFLOW_PUBLIC_URL", "http://127.0.0.1:8001").rstrip("/")
TYPES = {"Building Permit", "Business Permit", "Renovation Permit", "Signage Permit", "Other"}
STATUSES = {"Submitted", "Under Review", "Approved", "Needs Information", "Rejected"}
PASSWORD_ROUNDS = 310_000
LOGIN_WINDOW = timedelta(minutes=15)
LOGIN_FAILURE_LIMIT = 5
LOGIN_REQUEST_LIMIT = 20
RESET_TOKEN_LIFETIME = timedelta(minutes=30)


def db_connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    return db


def initialize_db():
    with db_connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS applicant_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        account_columns = {row[1] for row in db.execute("PRAGMA table_info(applicant_accounts)")}
        if "auth_version" not in account_columns:
            db.execute("ALTER TABLE applicant_accounts ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0")
        db.execute("""CREATE TABLE IF NOT EXISTS permits (
            id TEXT PRIMARY KEY, applicant_name TEXT NOT NULL, email TEXT NOT NULL,
            permit_type TEXT NOT NULL, project_name TEXT NOT NULL, location TEXT NOT NULL,
            description TEXT NOT NULL, submitted_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Submitted')""")
        permit_columns = {row[1] for row in db.execute("PRAGMA table_info(permits)")}
        if "applicant_id" not in permit_columns:
            db.execute("ALTER TABLE permits ADD COLUMN applicant_id INTEGER REFERENCES applicant_accounts(id)")
        db.execute("""CREATE TABLE IF NOT EXISTS auth_attempts (
            bucket TEXT PRIMARY KEY, requests INTEGER NOT NULL, failures INTEGER NOT NULL,
            window_started TEXT NOT NULL, blocked_until TEXT)""")
        db.execute("""CREATE TABLE IF NOT EXISTS password_reset_tokens (
            token_hash TEXT PRIMARY KEY, applicant_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL, used_at TEXT)""")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        db.execute("DELETE FROM auth_attempts WHERE window_started < ?", (cutoff,))
        db.execute("DELETE FROM password_reset_tokens WHERE expires_at < ? OR used_at IS NOT NULL", (datetime.now(timezone.utc).isoformat(),))


async def scheduled_backups():
    interval = max(1, int(os.getenv("PERMITFLOW_BACKUP_INTERVAL_HOURS", "24")))
    while True:
        try:
            await asyncio.to_thread(create_database_backup, DB_PATH)
        except Exception:
            logger.exception("Automated database backup failed")
        await asyncio.sleep(interval * 3600)


@asynccontextmanager
async def lifespan(_app):
    initialize_db()
    backup_task = asyncio.create_task(scheduled_backups())
    yield
    backup_task.cancel()
    try:
        await backup_task
    except asyncio.CancelledError:
        pass


app = FastAPI(title="PermitFlow API", description="Online permit application and tracking API.", version="1.0.0", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, session_cookie="permitflow_session", max_age=28800, same_site="lax", https_only=os.getenv("PERMITFLOW_COOKIE_SECURE", "false").lower() == "true")


class ApplicantRegistration(BaseModel):
    full_name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=6, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=12, max_length=128)


class ApplicantCredentials(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)


class PasswordReset(BaseModel):
    token: str = Field(min_length=32, max_length=200)
    password: str = Field(min_length=12, max_length=128)


class PermitSubmission(BaseModel):
    permit_type: str
    project_name: str = Field(min_length=2, max_length=120)
    location: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=10, max_length=2000)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ROUNDS)
    return f"{salt.hex()}${digest.hex()}"


def password_matches(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PASSWORD_ROUNDS)
        return secrets.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def rate_bucket(request: Request, scope: str, identity: str) -> str:
    remote = request.client.host if request.client else "unknown"
    return hashlib.sha256(f"{scope}:{remote}:{identity.casefold()}".encode()).hexdigest()


def check_rate_limit(bucket: str):
    now = datetime.now(timezone.utc)
    with db_connect() as db:
        row = db.execute("SELECT * FROM auth_attempts WHERE bucket = ?", (bucket,)).fetchone()
        if row and row["blocked_until"]:
            if datetime.fromisoformat(row["blocked_until"]) > now:
                raise HTTPException(429, "Too many attempts. Please wait 15 minutes and try again.", headers={"Retry-After": "900"})
        if row is None or now - datetime.fromisoformat(row["window_started"]) >= LOGIN_WINDOW:
            db.execute("INSERT OR REPLACE INTO auth_attempts (bucket, requests, failures, window_started, blocked_until) VALUES (?, 1, 0, ?, NULL)", (bucket, now.isoformat()))
            return
        requests = row["requests"] + 1
        blocked_until = (now + LOGIN_WINDOW).isoformat() if requests >= LOGIN_REQUEST_LIMIT else None
        db.execute("UPDATE auth_attempts SET requests = ?, blocked_until = ? WHERE bucket = ?", (requests, blocked_until, bucket))
        if blocked_until:
            raise HTTPException(429, "Too many attempts. Please wait 15 minutes and try again.", headers={"Retry-After": "900"})


def failed_attempt(bucket: str):
    now = datetime.now(timezone.utc)
    with db_connect() as db:
        row = db.execute("SELECT * FROM auth_attempts WHERE bucket = ?", (bucket,)).fetchone()
        if row is None or now - datetime.fromisoformat(row["window_started"]) >= LOGIN_WINDOW:
            db.execute("INSERT OR REPLACE INTO auth_attempts (bucket, requests, failures, window_started, blocked_until) VALUES (?, 1, 1, ?, NULL)", (bucket, now.isoformat()))
            failures = 1
        else:
            failures = row["failures"] + 1
            blocked_until = (now + LOGIN_WINDOW).isoformat() if failures >= LOGIN_FAILURE_LIMIT else row["blocked_until"]
            db.execute("UPDATE auth_attempts SET failures = ?, blocked_until = ? WHERE bucket = ?", (failures, blocked_until, bucket))
    if failures >= LOGIN_FAILURE_LIMIT:
        raise HTTPException(429, "Too many failed attempts. Please wait 15 minutes and try again.", headers={"Retry-After": "900"})


def clear_attempts(bucket: str):
    with db_connect() as db:
        db.execute("DELETE FROM auth_attempts WHERE bucket = ?", (bucket,))


DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))

def require_admin(request: Request):
    if not request.session.get("admin_username"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in to access admin tools")
    return request.session["admin_username"]


def require_applicant(request: Request):
    applicant_id = request.session.get("applicant_id")
    if not applicant_id:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in to access your applications")
    with db_connect() as db:
        applicant = db.execute("SELECT id, full_name, email, auth_version FROM applicant_accounts WHERE id = ?", (applicant_id,)).fetchone()
    if applicant is None or request.session.get("auth_version") != applicant["auth_version"]:
        request.session.clear()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Please sign in again")
    return dict(applicant)


def admin_configured():
    if not ADMIN_USERNAME or not ADMIN_PASSWORD:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Admin sign-in is not configured. Set PERMITFLOW_ADMIN_USERNAME and PERMITFLOW_ADMIN_PASSWORD in the hosting environment.")


def reset_email(applicant_name: str, email: str, token: str):
    link = f"{PUBLIC_URL}/applicant/reset-password?token={token}"
    send_email(email, "Reset your PermitFlow password", f"Hello {applicant_name},\n\nUse this link within 30 minutes to reset your PermitFlow password:\n{link}\n\nIf you did not request a reset, you can ignore this email.")


def permit_receipt(email: str, name: str, project: str, permit_id: str):
    send_email(email, "Permit application received", f"Hello {name},\n\nYour application for {project} has been received.\nApplication ID: {permit_id}\nStatus: Submitted\n\nSign in to PermitFlow to follow its progress.")


def status_notice(email: str, name: str, project: str, permit_id: str, new_status: str):
    send_email(email, "Permit application status updated", f"Hello {name},\n\nThe status of {project} ({permit_id}) is now: {new_status}.\n\nSign in to PermitFlow to view your application details.")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "PermitFlow"}


@app.post("/api/applicant/register", status_code=201)
def register_applicant(data: ApplicantRegistration, request: Request):
    email = data.email.strip().lower()
    try:
        with db_connect() as db:
            cursor = db.execute("INSERT INTO applicant_accounts (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)", (data.full_name.strip(), email, hash_password(data.password), datetime.now(timezone.utc).isoformat()))
            applicant_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists. Sign in instead.")
    request.session.clear()
    request.session["applicant_id"] = applicant_id
    request.session["auth_version"] = 0
    return {"authenticated": True, "full_name": data.full_name.strip(), "email": email}


@app.post("/api/applicant/login")
def applicant_login(data: ApplicantCredentials, request: Request):
    email = data.email.strip().lower()
    bucket = rate_bucket(request, "applicant-login", email)
    check_rate_limit(bucket)
    with db_connect() as db:
        applicant = db.execute("SELECT * FROM applicant_accounts WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
    if applicant is None:
        password_matches(data.password, DUMMY_PASSWORD_HASH)
        failed_attempt(bucket)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Email or password is incorrect")
    if not password_matches(data.password, applicant["password_hash"]):
        failed_attempt(bucket)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Email or password is incorrect")
    clear_attempts(bucket)
    request.session.clear()
    request.session["applicant_id"] = applicant["id"]
    request.session["auth_version"] = applicant["auth_version"]
    return {"authenticated": True, "full_name": applicant["full_name"], "email": applicant["email"]}


@app.post("/api/applicant/password/forgot")
def forgot_password(data: PasswordResetRequest, request: Request, background_tasks: BackgroundTasks):
    email = data.email.strip().lower()
    bucket = rate_bucket(request, "password-reset", email)
    check_rate_limit(bucket)
    with db_connect() as db:
        applicant = db.execute("SELECT id, full_name, email FROM applicant_accounts WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
        if applicant:
            token = secrets.token_urlsafe(32)
            digest = hashlib.sha256(token.encode()).hexdigest()
            expires = (datetime.now(timezone.utc) + RESET_TOKEN_LIFETIME).isoformat()
            db.execute("UPDATE password_reset_tokens SET used_at = ? WHERE applicant_id = ? AND used_at IS NULL", (datetime.now(timezone.utc).isoformat(), applicant["id"]))
            db.execute("INSERT INTO password_reset_tokens (token_hash, applicant_id, expires_at) VALUES (?, ?, ?)", (digest, applicant["id"], expires))
            background_tasks.add_task(reset_email, applicant["full_name"], applicant["email"], token)
    failed_attempt(bucket)
    return {"message": "If an account exists for that email, a reset link will be sent."}


@app.post("/api/applicant/password/reset")
def reset_password(data: PasswordReset, request: Request):
    digest = hashlib.sha256(data.token.encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with db_connect() as db:
        token_row = db.execute("SELECT applicant_id FROM password_reset_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?", (digest, now)).fetchone()
        if token_row is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "This reset link is invalid or expired. Request a new one.")
        db.execute("UPDATE applicant_accounts SET password_hash = ?, auth_version = auth_version + 1 WHERE id = ?", (hash_password(data.password), token_row["applicant_id"]))
        db.execute("UPDATE password_reset_tokens SET used_at = ? WHERE applicant_id = ? AND used_at IS NULL", (now, token_row["applicant_id"]))
    request.session.clear()
    return {"message": "Password updated. Sign in with your new password."}


@app.get("/api/applicant/session")
def applicant_session(applicant: dict = Depends(require_applicant)):
    return {"authenticated": True, "full_name": applicant["full_name"], "email": applicant["email"]}


@app.post("/api/applicant/logout")
def applicant_logout(request: Request):
    request.session.clear()
    return {"authenticated": False}


@app.post("/api/admin/login")
def admin_login(request: Request, credentials: dict):
    admin_configured()
    username = str(credentials.get("username", "")).strip()
    bucket = rate_bucket(request, "admin-login", username)
    check_rate_limit(bucket)
    password = str(credentials.get("password", ""))
    if not secrets.compare_digest(username, ADMIN_USERNAME) or not secrets.compare_digest(password, ADMIN_PASSWORD):
        failed_attempt(bucket)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "The username or password is incorrect")
    clear_attempts(bucket)
    request.session.clear()
    request.session["admin_username"] = ADMIN_USERNAME
    return {"authenticated": True, "username": ADMIN_USERNAME}


@app.get("/api/admin/session")
def admin_session(username: str = Depends(require_admin)):
    return {"authenticated": True, "username": username}


@app.post("/api/admin/logout")
def admin_logout(request: Request):
    request.session.clear()
    return {"authenticated": False}


@app.get("/api/permits")
def applicant_list_permits(status_filter: str | None = Query(None, alias="status"), search: str | None = Query(None, max_length=120), applicant: dict = Depends(require_applicant)):
    sql, args = "SELECT * FROM permits WHERE applicant_id = ?", [applicant["id"]]
    if status_filter and status_filter != "All statuses":
        sql += " AND status = ?"; args.append(status_filter)
    if search:
        sql += " AND (id LIKE ? OR project_name LIKE ?)"
        term = f"%{search}%"; args.extend([term, term])
    sql += " ORDER BY submitted_at DESC"
    with db_connect() as db:
        return [dict(row) for row in db.execute(sql, args).fetchall()]


@app.get("/api/permits/{permit_id}")
def applicant_get_permit(permit_id: str, applicant: dict = Depends(require_applicant)):
    with db_connect() as db:
        row = db.execute("SELECT * FROM permits WHERE id = ? AND applicant_id = ?", (permit_id, applicant["id"])).fetchone()
    if row is None:
        raise HTTPException(404, "Permit application not found")
    return dict(row)


@app.post("/api/permits", status_code=201)
def submit_permit(data: PermitSubmission, background_tasks: BackgroundTasks, applicant: dict = Depends(require_applicant)):
    if data.permit_type not in TYPES:
        raise HTTPException(422, "Choose a valid permit type")
    permit_id = f"PF-{uuid4().hex[:8].upper()}"
    with db_connect() as db:
        db.execute("""INSERT INTO permits
          (id, applicant_name, email, permit_type, project_name, location, description, submitted_at, status, applicant_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
          (permit_id, applicant["full_name"], applicant["email"], data.permit_type,
           data.project_name.strip(), data.location.strip(), data.description.strip(),
           datetime.now(timezone.utc).isoformat(), "Submitted", applicant["id"]))
        row = dict(db.execute("SELECT * FROM permits WHERE id = ?", (permit_id,)).fetchone())
    background_tasks.add_task(permit_receipt, applicant["email"], applicant["full_name"], data.project_name.strip(), permit_id)
    return row


@app.get("/api/applicant/summary")
def applicant_summary(applicant: dict = Depends(require_applicant)):
    with db_connect() as db:
        total = db.execute("SELECT COUNT(*) FROM permits WHERE applicant_id = ?", (applicant["id"],)).fetchone()[0]
        progress = db.execute("SELECT COUNT(*) FROM permits WHERE applicant_id = ? AND status IN ('Submitted','Under Review','Needs Information')", (applicant["id"],)).fetchone()[0]
        approved = db.execute("SELECT COUNT(*) FROM permits WHERE applicant_id = ? AND status = 'Approved'", (applicant["id"],)).fetchone()[0]
    return {"total": total, "in_progress": progress, "approved": approved}


@app.get("/api/admin/permits")
def admin_list_permits(_admin: str = Depends(require_admin)):
    with db_connect() as db:
        return [dict(row) for row in db.execute("SELECT * FROM permits ORDER BY submitted_at DESC").fetchall()]


@app.get("/api/admin/permits/{permit_id}")
def admin_get_permit(permit_id: str, _admin: str = Depends(require_admin)):
    with db_connect() as db:
        row = db.execute("SELECT * FROM permits WHERE id = ?", (permit_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Permit application not found")
    return dict(row)


@app.patch("/api/admin/permits/{permit_id}/status")
def admin_update_status(permit_id: str, background_tasks: BackgroundTasks, status_value: str = Query(..., alias="status"), _admin: str = Depends(require_admin)):
    if status_value not in STATUSES:
        raise HTTPException(422, "Choose a valid application status")
    with db_connect() as db:
        row = db.execute("SELECT * FROM permits WHERE id = ?", (permit_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Permit application not found")
        previous = row["status"]
        db.execute("UPDATE permits SET status = ? WHERE id = ?", (status_value, permit_id))
        updated = dict(db.execute("SELECT * FROM permits WHERE id = ?", (permit_id,)).fetchone())
    if previous != status_value:
        background_tasks.add_task(status_notice, updated["email"], updated["applicant_name"], updated["project_name"], permit_id, status_value)
    return updated


@app.get("/api/summary")
def summary():
    with db_connect() as db:
        total = db.execute("SELECT COUNT(*) FROM permits").fetchone()[0]
        progress = db.execute("SELECT COUNT(*) FROM permits WHERE status IN ('Submitted','Under Review','Needs Information')").fetchone()[0]
        approved = db.execute("SELECT COUNT(*) FROM permits WHERE status = 'Approved'").fetchone()[0]
    return {"total": total, "in_progress": progress, "approved": approved}


@app.get("/", include_in_schema=False)
def frontend(request: Request):
    page = "index.html" if request.session.get("applicant_id") else "applicant-auth.html"
    return FileResponse(FRONTEND / page)


@app.get("/applicant/login", include_in_schema=False)
@app.get("/applicant/reset-password", include_in_schema=False)
def applicant_auth_page():
    return FileResponse(FRONTEND / "applicant-auth.html")


@app.get("/admin", include_in_schema=False)
def admin_page(request: Request):
    page = "admin.html" if request.session.get("admin_username") else "admin-login.html"
    return FileResponse(FRONTEND / page)


@app.get("/admin/login", include_in_schema=False)
def admin_login_page():
    return FileResponse(FRONTEND / "admin-login.html")


app.mount("/static", StaticFiles(directory=FRONTEND / "static"), name="static")



