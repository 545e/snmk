"""
SNMK - Authorized OSINT query builder (Google dorking)
======================================================

Builds reviewable Google search queries for a domain the operator is
authorized to assess. This module never contacts Google, never scrapes
results and never downloads the documents a query points at: it produces
the query text and a search URL that a human opens in a browser.

Safety rules enforced here:

* only a syntactically valid, operator-supplied domain is accepted;
* every operator value is stripped of control characters and quoted, so it
  cannot inject extra search operators;
* templates describe an authorized domain's own exposure (documents,
  login panels, listing pages, configuration files), not credential
  harvesting or third-party data collection.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote_plus

from core.database import db

__all__ = [
    "DorkError",
    "GoogleDorkBuilder",
    "DORK_TEMPLATES",
    "SUPPORTED_FILE_TYPES",
    "dork_builder",
]

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

SUPPORTED_FILE_TYPES = (
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv",
    "json", "xml", "sql", "bak", "env", "log", "yml", "yaml", "conf",
    "ini", "zip", "tar", "gz",
)


class DorkError(ValueError):
    """Raised when a dork cannot be built safely."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean_value(value: str, *, max_length: int = 200) -> str:
    """Normalises an operator value so it cannot inject search operators."""
    if not isinstance(value, str):
        raise DorkError("Operator values must be strings.")
    cleaned = "".join(ch for ch in value if ch.isprintable() and ch not in '"\r\n')
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        raise DorkError("Operator values cannot be empty.")
    if len(cleaned) > max_length:
        raise DorkError(f"Operator values are limited to {max_length} characters.")
    if re.search(r"\b(?:site|filetype|inurl|intitle|intext|inanchor|ext|filename|cache):", cleaned, re.I):
        raise DorkError("Operator values cannot contain search operators.")
    return cleaned


def _quote_value(value: str) -> str:
    return f'"{_clean_value(value)}"'


# Templates are intentionally about one's own authorized domain.
DORK_TEMPLATES: dict[str, dict[str, str]] = {
    "public_documents": {
        "label": "Publicly indexed documents",
        "description": "Documents from the authorized domain that search engines have indexed.",
        "query": "site:{domain} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:ppt OR filetype:pptx)",
    },
    "login_panels": {
        "label": "Login and admin panels",
        "description": "Pages on the authorized domain that look like authentication or administration entry points.",
        "query": "site:{domain} (inurl:login OR inurl:signin OR inurl:admin OR intitle:\"login\" OR intitle:\"admin\")",
    },
    "directory_listing": {
        "label": "Open directory listings",
        "description": "Auto-generated index pages that may expose files under the authorized domain.",
        "query": "site:{domain} intitle:\"index of\"",
    },
    "configuration_files": {
        "label": "Indexed configuration and environment files",
        "description": "Configuration artefacts that should never be public on the authorized domain.",
        "query": "site:{domain} (filetype:env OR filetype:ini OR filetype:conf OR filetype:yml OR filetype:yaml)",
    },
    "backup_files": {
        "label": "Backup and archive files",
        "description": "Backup artefacts indexed under the authorized domain.",
        "query": "site:{domain} (filetype:bak OR filetype:old OR filetype:zip OR filetype:tar OR filetype:gz)",
    },
    "error_messages": {
        "label": "Verbose error pages",
        "description": "Indexed stack traces or error pages that can disclose internals.",
        "query": "site:{domain} (\"stack trace\" OR \"sql syntax\" OR \"exception in thread\" OR \"fatal error\")",
    },
}


class GoogleDorkBuilder:
    """Builds and records authorized OSINT search queries for one domain."""

    def __init__(self) -> None:
        self._history: list[dict[str, Any]] = []
        self._tables_ready = False

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    @staticmethod
    def normalize_domain(domain: str) -> str:
        raw = (domain or "").strip().lower().rstrip(".")
        if raw.startswith(("http://", "https://")):
            from urllib.parse import urlparse

            raw = (urlparse(raw).hostname or "").rstrip(".")
        if not _DOMAIN_RE.fullmatch(raw):
            raise DorkError("A valid domain name is required (for example example.com).")
        return raw

    # ------------------------------------------------------------------
    # Query construction
    # ------------------------------------------------------------------
    def build(
        self,
        domain: str,
        *,
        exact_phrase: str | None = None,
        filetype: str | None = None,
        inurl: str | None = None,
        intitle: str | None = None,
        intext: str | None = None,
        template_id: str | None = None,
        extra_operator: str | None = None,
    ) -> dict[str, Any]:
        host = self.normalize_domain(domain)
        parts: list[str] = [f"site:{host}"]

        if template_id:
            template = DORK_TEMPLATES.get(template_id)
            if not template:
                raise DorkError(f"Unknown template '{template_id}'.")
            # Template queries are trusted constants; only the domain is substituted.
            query = template["query"].format(domain=host)
            result = {
                "template_id": template_id,
                "template_label": template["label"],
                "query": query,
                "search_url": self.search_url(query),
                "domain": host,
            }
            self._record(result, template_id=template_id)
            return result

        if exact_phrase:
            parts.append(_quote_value(exact_phrase))
        if filetype:
            ft = _clean_value(filetype, max_length=16).lower().lstrip(".")
            if ft not in SUPPORTED_FILE_TYPES:
                raise DorkError(
                    f"Unsupported file type '{ft}'. Supported: {', '.join(SUPPORTED_FILE_TYPES)}."
                )
            parts.append(f"filetype:{ft}")
        if inurl:
            parts.append(f"inurl:{_clean_value(inurl)}")
        if intitle:
            parts.append(f"intitle:{_quote_value(intitle)}")
        if intext:
            parts.append(f"intext:{_quote_value(intext)}")
        if extra_operator:
            # Only a fixed set of non-destructive operators is accepted. The
            # operator name is rebuilt from the allowlist, the value is cleaned.
            allowed = ("filename", "ext", "inanchor", "cache")
            op = "".join(
                ch for ch in extra_operator if ch.isprintable() and ch not in '"\r\n'
            ).strip()
            name, _, raw_value = op.partition(":")
            if name.strip().lower() not in allowed or not raw_value.strip():
                raise DorkError(
                    "extra_operator must be one of: " + ", ".join(f"{a}:" for a in allowed)
                )
            parts.append(f"{name.strip().lower()}:{_clean_value(raw_value)}")

        query = " ".join(parts)
        result = {
            "template_id": None,
            "template_label": "Custom query",
            "query": query,
            "search_url": self.search_url(query),
            "domain": host,
        }
        self._record(result)
        return result

    @staticmethod
    def search_url(query: str) -> str:
        """Returns a Google search URL for a query. Only a URL is produced."""
        return "https://www.google.com/search?q=" + quote_plus(query)

    def list_templates(self) -> list[dict[str, str]]:
        return [
            {"id": key, "label": value["label"], "description": value["description"]}
            for key, value in DORK_TEMPLATES.items()
        ]

    # ------------------------------------------------------------------
    # History (persisted when the database is available)
    # ------------------------------------------------------------------
    def _ensure_tables(self) -> None:
        if self._tables_ready:
            return
        try:
            with db.get_connection() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS osint_dork_history (
                        id TEXT PRIMARY KEY,
                        domain TEXT NOT NULL,
                        template_id TEXT,
                        query TEXT NOT NULL,
                        search_url TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
            self._tables_ready = True
        except Exception:
            # History is a convenience; failing to persist must not stop a query
            # from being generated. It stays in the in-memory buffer instead.
            self._tables_ready = False

    def _record(self, result: dict[str, Any], template_id: str | None = None) -> None:
        entry = {
            "id": f"dork_{uuid.uuid4().hex[:12]}",
            "domain": result["domain"],
            "template_id": template_id,
            "query": result["query"],
            "search_url": result["search_url"],
            "created_at": _utc_now(),
        }
        self._history.insert(0, entry)
        del self._history[100:]
        self._ensure_tables()
        if not self._tables_ready:
            return
        try:
            with db.get_connection() as conn:
                conn.execute(
                    "INSERT INTO osint_dork_history (id, domain, template_id, query, search_url, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        entry["id"], entry["domain"], entry["template_id"],
                        entry["query"], entry["search_url"], entry["created_at"],
                    ),
                )
                conn.commit()
        except Exception:
            self._tables_ready = False

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        if self._tables_ready:
            try:
                with db.get_connection() as conn:
                    rows = conn.execute(
                        "SELECT id, domain, template_id, query, search_url, created_at"
                        " FROM osint_dork_history ORDER BY created_at DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                return [dict(row) for row in rows]
            except Exception:
                self._tables_ready = False
        return self._history[:limit]

    def export_json(self, limit: int = 50) -> str:
        return json.dumps(self.history(limit), indent=2)


dork_builder = GoogleDorkBuilder()
