"""Explicit single-operator polling for a dedicated private bot. No chat archive."""

import hashlib
import math
import os
import re
import secrets
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request

from core import app_security

admin = Depends(app_security.require_role(["admin"]))


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def check_session(request: Request, ctx=admin):
    if (
        not app_security.is_auth_required()
        or os.getenv("TELEGRAM_DEDICATED_POLLING", "").lower() != "true"
    ):
        raise HTTPException(403, "Dedicated bot requires an authenticated session")
    cookie = request.cookies.get(app_security.SESSION_COOKIE_NAME)
    session = app_security.verify_session_token(cookie) if cookie else None
    if not session or session["identity"] != ctx.identity or session["role"] != "admin":
        raise HTTPException(403, "Sign in to continue")
    return digest(cookie)


def private_router(call):
    router = APIRouter(prefix="/telegram")
    # One private link, short-lived, deliberately unavailable on shared worker deployments.
    lock = threading.Lock()
    link = {}
    offset = 0

    def expire():
        with lock:
            if time.monotonic() >= link.get("until", 0):
                link.clear()

    def apply(update):
        msg = update.get("message") or {}
        chat = msg.get("chat") or {}
        sender = msg.get("from") or {}
        uid = sender.get("id")
        if (
            not uid
            or sender.get("is_bot")
            or uid != chat.get("id")
            or chat.get("type") != "private"
            or "forward_origin" in msg
            or "forward_date" in msg
            or not link
        ):
            return
        text = msg.get("text", "")
        if uid == link.get("chat") and text in {
            "/revoke",
            "/disconnect",
            "/stopsharing",
            "/deletedata",
        }:
            link.clear()
            return
        if msg.get("date", 0) < link["since"]:
            return
        if link["stage"] == "waiting" and text.startswith("/start "):
            if secrets.compare_digest(digest(text[7:]), link["challenge"]):
                link.pop("challenge")
                link.update(stage="confirm", chat=uid)
            return
        if uid != link.get("chat") or msg.get("date", 0) <= link.get("requested", 0):
            return
        if link["stage"] == "contact":
            contact = msg.get("contact") or {}
            if contact.get("user_id") == uid and not contact.get("vcard"):
                number = re.sub("[^0-9]", "", contact.get("phone_number", ""))
                if len(number) >= 5:
                    link.update(
                        stage="received",
                        reading={
                            "source": "Self-shared Telegram contact",
                            "masked": "•••" + number[-2:],
                            "timestamp": msg["date"],
                        },
                    )
        if link["stage"] == "location":
            point = msg.get("location") or {}
            a, b = point.get("latitude"), point.get("longitude")
            if (
                isinstance(a, (int, float))
                and isinstance(b, (int, float))
                and -90 <= a <= 90
                and -180 <= b <= 180
                and not point.get("live_period")
            ):
                accuracy = point.get("horizontal_accuracy")
                link.update(
                    stage="received",
                    reading={
                        "source": "Telegram-shared point, possibly manually chosen",
                        "latitude": a,
                        "longitude": b,
                        "timestamp": msg["date"],
                        "accuracy": (
                            accuracy
                            if isinstance(accuracy, (int, float))
                            and math.isfinite(accuracy)
                            and accuracy >= 0
                            else None
                        ),
                    },
                )

    @router.post("/private/{action}")
    def interact(action: str, owner=Depends(check_session)):  # noqa: B008
        nonlocal offset
        if action not in {
            "start",
            "refresh",
            "confirm",
            "contact",
            "location",
            "unlink",
        }:
            raise HTTPException(404)
        with lock:
            if time.monotonic() >= link.get("until", 0):
                link.clear()
            if link and owner != link["owner"]:
                raise HTTPException(409, "Bot busy")
            if action == "unlink":
                link.clear()
                return {"stage": "disconnected"}
            if action == "start":
                if link:
                    raise HTTPException(409, "Unlink first")
                if call("getWebhookInfo").get("url"):
                    raise HTTPException(409, "Webhook configured")
                bot = call("getMe")
                if not bot.get("is_bot") or not re.fullmatch(
                    "[a-zA-Z0-9_]+", bot.get("username", "")
                ):
                    raise HTTPException(502)
                key = secrets.token_urlsafe(32)
                link.update(
                    owner=owner,
                    challenge=digest(key),
                    stage="waiting",
                    since=int(time.time()),
                    until=time.monotonic() + 300,
                )
                timer = threading.Timer(301, expire)
                timer.daemon = True
                timer.start()
                return {
                    "stage": "waiting",
                    "url": "https://t.me/" + bot["username"] + "?start=" + key,
                }
            if not link:
                return {"stage": "disconnected"}
            if action == "refresh":
                updates = call(
                    "getUpdates",
                    {
                        "timeout": 0,
                        "offset": offset,
                        "allowed_updates": ["message"],
                        "limit": 50,
                    },
                )
                for update in updates:
                    if update["update_id"] >= offset:
                        offset = update["update_id"] + 1
                        apply(update)
                if not link or time.monotonic() >= link["until"]:
                    link.clear()
                    return {"stage": "disconnected"}
            elif action == "confirm" and link["stage"] == "confirm":
                link["stage"] = "linked"
            elif action in ("location", "contact") and link["stage"] == "linked":
                if (
                    os.getenv(
                        "TELEGRAM_" + action.upper() + "_SHARING_ENABLED", ""
                    ).lower()
                    != "true"
                ):
                    raise HTTPException(403)
                link.update(stage=action, requested=int(time.time()))
            else:
                raise HTTPException(409)
            if link["stage"] == "received":
                link["stage"] = "linked"
                return {"stage": "linked", "reading": link.pop("reading")}
            return {
                "stage": link["stage"],
                "chat": ("•••" + str(link["chat"])[-4:]) if link.get("chat") else None,
            }

    return router
