"""
SNMK Web Crawler API
====================
Starts bounded, scope-enforced crawls, exposes their results and supports
cooperative cancellation. Results are kept in memory while a crawl runs and
persisted to ``scan_results`` (result_type ``crawler_results``) when it ends.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.error_sanitizer import safe_error
from core.persistent_store import persistent_store
from core.web_crawler import CrawlRefused, WebCrawler

router = APIRouter(prefix="/api", tags=["Crawler"])

_CRAWLS: dict[str, dict[str, Any]] = {}
_CRAWLERS: dict[str, WebCrawler] = {}


class CrawlStartRequest(BaseModel):
    target: str = Field(..., min_length=1, description="Authorized target URL")
    max_depth: int = Field(default=3, ge=0, le=10)
    max_urls: int = Field(default=200, ge=1, le=2000)
    concurrency: int = Field(default=6, ge=1, le=20)
    timeout: float = Field(default=10.0, ge=1.0, le=60.0)


async def _run_crawl(crawler: WebCrawler, target: str) -> None:
    try:
        result = await crawler.crawl(target)
        _CRAWLS[crawler.crawl_id] = {**result, "status": "COMPLETED"}
        try:
            persistent_store.record_result(crawler.crawl_id, "crawler_results", result)
        except Exception as exc:  # noqa: BLE001
            _CRAWLS[crawler.crawl_id]["persistence_error"] = safe_error("Crawl persistence failed", exc)
    except CrawlRefused as exc:
        _CRAWLS[crawler.crawl_id] = {
            "crawl_id": crawler.crawl_id,
            "status": "REFUSED",
            "error": str(exc),
        }
    except Exception as exc:  # noqa: BLE001
        _CRAWLS[crawler.crawl_id] = {
            "crawl_id": crawler.crawl_id,
            "status": "FAILED",
            "error": safe_error("Crawl failed", exc),
        }
    finally:
        _CRAWLERS.pop(crawler.crawl_id, None)


@router.post("/crawler/start", dependencies=[Depends(require_role(["admin", "operator"]))])
async def start_crawl(req: CrawlStartRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
    """Start a bounded crawl of an authorized target."""
    from core.database import db

    crawler = WebCrawler(
        max_urls=req.max_urls,
        max_depth=req.max_depth,
        concurrency=req.concurrency,
        timeout=req.timeout,
        # Persist every real observation (status code or transport error).
        transaction_recorder=lambda txn: db.save_http_transaction(txn.model_dump()),
    )
    _CRAWLERS[crawler.crawl_id] = crawler
    _CRAWLS[crawler.crawl_id] = {
        "crawl_id": crawler.crawl_id,
        "status": "RUNNING",
        "target": req.target,
    }
    background_tasks.add_task(_run_crawl, crawler, req.target)
    return {"crawl_id": crawler.crawl_id, "status": "RUNNING"}


@router.get("/crawler/results/{crawl_id}")
async def get_crawl_results(crawl_id: str) -> dict[str, Any]:
    """Return live or persisted results for a crawl."""
    if crawl_id in _CRAWLS:
        return _CRAWLS[crawl_id]
    for row in persistent_store.get_results(crawl_id):
        if row.get("result_type") == "crawler_results":
            try:
                stored = json.loads(row.get("result_data") or "{}")
            except (TypeError, ValueError):
                stored = {}
            return {"crawl_id": crawl_id, "status": "COMPLETED", **stored}
    raise HTTPException(status_code=404, detail=f"Crawl {crawl_id} not found.")


@router.post("/crawler/{crawl_id}/cancel", dependencies=[Depends(require_role(["admin", "operator"]))])
async def cancel_crawl(crawl_id: str) -> dict[str, Any]:
    """Cooperatively cancel a running crawl."""
    crawler = _CRAWLERS.get(crawl_id)
    if crawler is None:
        raise HTTPException(status_code=404, detail=f"Running crawl {crawl_id} not found.")
    crawler.cancel()
    return {"crawl_id": crawl_id, "status": "CANCELLING"}
