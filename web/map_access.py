"""Server-side MAP step-up. Provision a login name with python -m web.map_access."""

import getpass
import hashlib
import logging
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from core import app_security as security
from core.database import DB_PATH

router = APIRouter(prefix="/api/map/v5/access", tags=["MAP access"])
COOKIE = "snmk_map_grant"
LOG = logging.getLogger(__name__)
SECRET = re.compile(r"[0-9]{6,12}")
ACCESS = frozenset(
    router.prefix + "/" + action
    for action in ("status", "lock", "unlock", "change-pin")
)


@contextmanager
def database():
    with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS map_pin (
                account TEXT PRIMARY KEY, verifier TEXT NOT NULL,
                failures INTEGER DEFAULT 0, blocked REAL DEFAULT 0)""")
            db.execute("""CREATE TABLE IF NOT EXISTS map_grant (
                digest TEXT PRIMARY KEY, account TEXT, session TEXT,
                expires REAL, idle REAL)""")
            yield db


def provision(account, pin):
    if not account.strip() or not SECRET.fullmatch(pin):
        raise ValueError("Enter the login name and 6–12 digits.")
    verifier = security.hash_password(pin, iterations=600000)
    with database() as db:
        db.execute(
            "INSERT OR REPLACE INTO map_pin(account,verifier) VALUES (?,?)",
            (account, verifier),
        )
        db.execute("DELETE FROM map_grant WHERE account=?", (account,))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def principal(request):
    # SNMK login names are self-declared. Only an administrator at the
    # server console may enroll a name. Never allow web-based first claim.
    if not security.is_auth_required():
        raise HTTPException(
            403, "Enable SNMK authentication and sign in to use secure MAP."
        )
    token = request.cookies.get(security.SESSION_COOKIE_NAME, "")
    session = security.verify_session_token(token) if token else None
    if not session:
        raise HTTPException(401, "Sign in to SNMK before opening MAP.")
    ctx = security.authenticate_request(request)
    if (
        session["role"] not in ("admin", "operator")
        or ctx.role != session["role"]
        or ctx.identity != session["identity"]
    ):
        raise HTTPException(403, "MAP permission required.")
    return ctx.identity, digest(token)


def grant(request, touch=False):
    name, session = principal(request)
    key = digest(request.cookies.get(COOKIE, ""))
    now = time.time()
    with database() as db:
        row = db.execute(
            "SELECT * FROM map_grant WHERE digest=? AND account=? AND session=? AND expires>? AND idle>?",
            (key, name, session, now, now),
        ).fetchone()
        if row and touch:
            db.execute("UPDATE map_grant SET idle=? WHERE digest=?", (now + 600, key))
    return row


async def gate(request: Request, call_next):
    path = request.scope["path"]
    if request.method == "OPTIONS" or not path.startswith(
        ("/api/map/", "/api/cases/", "/api/phone/", "/api/location/")
    ):
        return await call_next(request)
    # Legacy syntax-only alias shares the existing email validator.
    if path in ("/api/map/email/validate", "/api/phone/workspace/email"):
        return await call_next(request)
    try:
        if (
            request.method not in ("GET", "HEAD")
            and request.headers.get("X-Requested-With") != "SNMK"
        ):
            raise HTTPException(403, "MAP request header required.")
        if path not in ACCESS and not await run_in_threadpool(grant, request, True):
            raise HTTPException(423, "Unlock MAP to continue.")
    except HTTPException as exc:
        return JSONResponse(
            {"detail": exc.detail},
            status_code=exc.status_code,
            headers={"Cache-Control": "no-store"},
        )
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/status")
def status(request: Request):
    name, _ = principal(request)
    row = grant(request)
    with database() as db:
        ready = db.execute("SELECT 1 FROM map_pin WHERE account=?", (name,)).fetchone()
    return {
        "map_unlocked": bool(row),
        "setup_required": not ready,
        "remaining": max(0, min(row["idle"], row["expires"]) - time.time())
        if row
        else 0,
    }


@router.post("/lock")
def lock(request: Request, response: Response):
    name, session = principal(request)
    with database() as db:
        db.execute(
            "DELETE FROM map_grant WHERE session=? AND account=?", (session, name)
        )
    response.delete_cookie(COOKIE, path="/api", httponly=True, samesite="strict")
    LOG.info("MAP session locked")
    return {"map_unlocked": False}


@router.post("/change-pin")
@router.post("/unlock")
async def unlock(request: Request, response: Response):
    name, session = principal(request)
    change = request.url.path.endswith("/change-pin")
    if change and not await run_in_threadpool(grant, request):
        raise HTTPException(423, "Unlock MAP first.")
    # Parse locally to keep submitted PINs out of FastAPI validation errors.
    try:
        data = await request.json()
    except ValueError:
        data = None
    pin = data.get("pin") if isinstance(data, dict) else None
    new = data.get("new_pin") if change and isinstance(data, dict) else None
    if (
        not isinstance(pin, str)
        or not SECRET.fullmatch(pin)
        or (
            change
            and (not isinstance(new, str) or not SECRET.fullmatch(new) or pin == new)
        )
    ):
        raise HTTPException(422, "Use 6–12 digits and a different replacement PIN.")
    session_token = secrets.token_urlsafe(32)
    await run_in_threadpool(
        verify, name, session, pin, new if change else None, digest(session_token)
    )
    if change:
        response.delete_cookie(COOKIE, path="/api")
    else:
        response.set_cookie(
            COOKIE,
            session_token,
            max_age=1800,
            path="/api",
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="strict",
        )
    return {"map_unlocked": not change, "remaining": 0 if change else 600}


def verify(name, session, pin, new, key):
    now = time.time()
    with database() as db:
        # Reserve an attempt before hashing, without blocking unrelated DB writes.
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM map_pin WHERE account=?", (name,)).fetchone()
        if not row:
            raise HTTPException(
                403, "Ask your server administrator to enroll MAP access."
            )
        if row["blocked"] > now:
            raise HTTPException(429, "Too many attempts. Try again later.")
        count = 1 if row["blocked"] else row["failures"] + 1
        db.execute(
            "UPDATE map_pin SET failures=?, blocked=? WHERE account=?",
            (count, now + 900 if count >= 5 else 0, name),
        )
    if not security.verify_password(pin, row["verifier"]):
        LOG.warning("MAP verification failed")
        raise HTTPException(403, "Incorrect MAP passcode.")
    replacement = (
        security.hash_password(new, iterations=600000) if new else row["verifier"]
    )
    with database() as db:
        updated = db.execute(
            "UPDATE map_pin SET failures=0, blocked=0, verifier=? WHERE account=? AND verifier=?",
            (replacement, name, row["verifier"]),
        )
        if not updated.rowcount:
            raise HTTPException(409, "Access changed. Try again.")
        db.execute(
            "DELETE FROM map_grant WHERE expires<=? OR idle<=? OR session=?",
            (now, now, session),
        )
        if new:
            db.execute("DELETE FROM map_grant WHERE account=?", (name,))
        else:
            db.execute(
                "INSERT INTO map_grant VALUES (?,?,?,?,?)",
                (key, name, session, now + 1800, now + 600),
            )
    LOG.info("MAP passcode changed" if new else "MAP session unlocked")


if __name__ == "__main__":
    account = input("SNMK login name to enroll or reset: ").strip()
    value = getpass.getpass("New MAP PIN (6–12 digits): ")
    if value != getpass.getpass("Confirm PIN: "):
        raise SystemExit("PINs differ.")
    provision(account, value)
    print("MAP credential saved. Previous MAP sessions revoked.")
