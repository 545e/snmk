"""
SNMK Plugin Event System
Auditable event bus supporting plugin lifecycle and security events with
recursion loop prevention and idempotency key deduplication.
"""

from __future__ import annotations

import inspect
import logging
import threading
import uuid
from collections import OrderedDict, deque
from contextvars import ContextVar
from typing import Any, Callable

from core.audit import audit as audit_log
from core.error_sanitizer import safe_log_text
from core.time_utils import utc_iso

logger = logging.getLogger("snmk.plugins.events")

SUPPORTED_EVENTS = frozenset({
    "plugin.discovered",
    "plugin.validated",
    "plugin.installed",
    "plugin.enabled",
    "plugin.disabled",
    "plugin.configured",
    "plugin.started",
    "plugin.completed",
    "plugin.failed",
    "plugin.updated",
    "plugin.uninstalled",
    "scan.completed",
    "vulnerability.detected",
    "report.generated",
    "automation.completed",
})

_MAX_EVENT_DEPTH = 4
_active_chain: ContextVar[tuple[str, ...]] = ContextVar("snmk_plugin_event_chain", default=())


class PluginEventBus:
    """Thread-safe event dispatcher with loop guard and idempotency cache."""

    def __init__(self, max_idempotency_keys: int = 512, max_history: int = 200):
        self._lock = threading.Lock()
        self._subscribers: dict[str, list[tuple[str, Callable[[str, dict[str, Any]], Any]]]] = {}
        self._seen_keys: OrderedDict[str, str] = OrderedDict()
        self._max_keys = max_idempotency_keys
        self._history: deque[dict[str, Any]] = deque(maxlen=max_history)

    def subscribe(self, event_type: str, handler_name: str, callback: Callable[[str, dict[str, Any]], Any]) -> None:
        with self._lock:
            handlers = self._subscribers.setdefault(event_type, [])
            if not any(existing_name == handler_name for existing_name, _ in handlers):
                handlers.append((handler_name, callback))

    def unsubscribe(self, event_type: str, handler_name: str) -> bool:
        with self._lock:
            handlers = self._subscribers.get(event_type, [])
            remaining = [(name, cb) for name, cb in handlers if name != handler_name]
            removed = len(remaining) != len(handlers)
            self._subscribers[event_type] = remaining
            return removed

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)[-max(1, min(limit, 200)):][::-1]

    def clear_for_tests(self) -> None:
        with self._lock:
            self._subscribers.clear()
            self._seen_keys.clear()
            self._history.clear()

    async def emit(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        *,
        idempotency_key: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Emit an event safely, rejecting loops and deduplicating repeated idempotency keys."""
        payload = dict(payload or {})
        chain = _active_chain.get()

        if len(chain) >= _MAX_EVENT_DEPTH or event_type in chain:
            logger.warning("Prevented recursive plugin event loop for %s (chain=%s)", safe_log_text(event_type), chain)
            return {
                "emitted": False,
                "reason": "event_loop_prevented",
                "event_type": event_type,
                "chain": list(chain),
            }

        with self._lock:
            if idempotency_key:
                if idempotency_key in self._seen_keys:
                    return {
                        "emitted": False,
                        "reason": "duplicate_idempotency_key",
                        "event_type": event_type,
                        "idempotency_key": idempotency_key,
                    }
                self._seen_keys[idempotency_key] = utc_iso()
                while len(self._seen_keys) > self._max_keys:
                    self._seen_keys.popitem(last=False)

            handlers = list(self._subscribers.get(event_type, []))
            event_record = {
                "event_id": f"evt_{uuid.uuid4().hex[:12]}",
                "event_type": event_type,
                "timestamp": utc_iso(),
                "actor": actor,
                "plugin_id": payload.get("plugin_id"),
                "summary": str(payload.get("summary", ""))[:240],
                "handler_count": len(handlers),
            }
            self._history.append(event_record)

        token = _active_chain.set(chain + (event_type,))
        handler_errors: list[str] = []
        dispatched: list[str] = []
        try:
            for handler_name, callback in handlers:
                try:
                    res = callback(event_type, payload)
                    if inspect.isawaitable(res):
                        await res
                    dispatched.append(handler_name)
                except Exception as exc:
                    err = safe_log_text(exc)
                    handler_errors.append(f"{handler_name}: {err}")
                    logger.warning("Plugin event subscriber '%s' failed for %s: %s", handler_name, event_type, err)
        finally:
            _active_chain.reset(token)

        audit_log.record(
            action=event_type,
            resource=str(payload.get("plugin_id") or payload.get("target") or "plugins"),
            status="WARN" if handler_errors else "OK",
            detail=event_record["summary"] or f"dispatched={len(dispatched)}",
            actor=actor,
        )
        return {
            "emitted": True,
            **event_record,
            "dispatched": dispatched,
            "errors": handler_errors,
        }


plugin_event_bus = PluginEventBus()
