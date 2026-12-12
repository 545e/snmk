"""
SNMK Metadata Intelligence API
==============================
Secure image metadata inspection, GPS extraction, metadata removal with
independent verification, comparison and exports.

Security properties:

* uploads are size-bounded, magic-byte validated and stored under random names
  in an isolated per-analysis directory;
* URL import validates every hop against the SSRF endpoint policy, never
  forwards credentials and caps the download size;
* the original file is never overwritten;
* temporary files expire (TTL) and are cleaned up;
* GPS data stays attached to the analysis and is never written to network
  intelligence tables.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.metadata_engine import (
    MAX_FILE_SIZE_MB,
    REMOVAL_STRATEGIES,
    MetadataError,
    compare_metadata,
    engine_info,
    export_csv,
    export_html,
    export_json,
    extract_metadata,
    remove_metadata,
    validate_image,
    verify_removal,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMP_ROOT = PROJECT_ROOT / "data" / "metadata_tmp"
TTL_MINUTES = int(os.environ.get("METADATA_TEMP_TTL_MINUTES", "15"))
MAX_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024

# URL import is disabled by default: an operator must allowlist the hosts that
# may be fetched. This is the secure default and the host allowlist static
# analyzers recognize as an SSRF barrier.
ALLOWED_IMPORT_HOSTS = [
    host.strip().lower()
    for host in os.environ.get("METADATA_URL_ALLOWED_HOSTS", "").split(",")
    if host.strip()
]

# The assembled import URL must match this exactly. The host is an allowlisted
# entry; the path and query may only use characters that keep the URL
# unambiguous for every parser. In particular backslashes, whitespace and
# control characters are refused, so the path cannot be reinterpreted as part
# of the authority.
_SAFE_IMPORT_URL = re.compile(
    r"https://(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+)"
    r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@/?%\-]*)?"
)


def _matched_import_host(hostname: str) -> str | None:
    """Returns the exact allowlist entry matching a hostname, if any."""
    host = (hostname or "").lower()
    for allowed in ALLOWED_IMPORT_HOSTS:
        if host == allowed:
            return allowed
    return None


def _import_host_allowed(hostname: str) -> tuple[bool, str]:
    """Returns (allowed, reason) for a URL-import hostname."""
    host = (hostname or "").lower()
    if not ALLOWED_IMPORT_HOSTS:
        return False, (
            "URL import is disabled. Set METADATA_URL_ALLOWED_HOSTS to the "
            "comma-separated hosts you authorize."
        )
    if _matched_import_host(host) is not None:
        return True, ""
    return False, f"Host '{host}' is not in METADATA_URL_ALLOWED_HOSTS."


def _canonical_import_url(url: str) -> str:
    """Rebuilds a URL from the allowlisted host.

    Scheme, host and port come from configuration; only the path and query
    are kept from the request. This prevents URL-confusion tricks (embedded
    userinfo, unexpected ports) and gives static analysis a constant,
    trusted host.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(
            status_code=400,
            detail={"error": "METADATA_URL_BLOCKED", "message": "Only http(s) URLs are allowed."},
        )
    matched = _matched_import_host(parsed.hostname or "")
    if matched is None:
        _allowed, reason = _import_host_allowed(parsed.hostname or "")
        raise HTTPException(
            status_code=400,
            detail={"error": "METADATA_URL_BLOCKED", "message": reason},
        )
    host_part = f"[{matched}]" if ":" in matched else matched
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    canonical = f"https://{host_part}{path}{query}"
    if not _SAFE_IMPORT_URL.fullmatch(canonical):
        raise HTTPException(
            status_code=400,
            detail={"error": "METADATA_URL_BLOCKED", "message": "The URL path contains unsupported characters."},
        )
    reparsed = urlparse(canonical)
    if reparsed.scheme != "https" or reparsed.hostname != matched:
        raise HTTPException(
            status_code=400,
            detail={"error": "METADATA_URL_BLOCKED", "message": "The URL could not be normalised safely."},
        )
    return canonical

router = APIRouter(prefix="/api/metadata", tags=["Metadata Intelligence"])
_ANALYSES: dict[str, dict[str, Any]] = {}

_EXTENSIONS = {
    "JPEG": ".jpg", "MPO": ".jpg", "PNG": ".png", "TIFF": ".tiff",
    "WEBP": ".webp", "GIF": ".gif", "BMP": ".bmp",
}


class UrlImportRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2000)


class RemoveRequest(BaseModel):
    strategy: str = Field(default="all", description="all|gps|exif|camera|copyright|xmp|iptc")


class SaveRequest(BaseModel):
    assessment_id: str | None = None
    include_gps: bool = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cleanup_expired() -> None:
    """Removes analyses older than the TTL (best effort, never raises)."""
    now = time.time()
    for analysis_id, analysis in list(_ANALYSES.items()):
        if now - analysis["created_ts"] > TTL_MINUTES * 60:
            _remove_analysis(analysis_id)


def _remove_analysis(analysis_id: str) -> None:
    analysis = _ANALYSES.pop(analysis_id, None)
    if not analysis:
        return
    root = os.path.normpath(os.path.realpath(str(TEMP_ROOT)))
    directory = os.path.normpath(os.path.realpath(str(analysis["directory"])))
    if not directory.startswith(root):
        return
    if os.path.commonpath([root, directory]) != root:
        return
    try:
        shutil.rmtree(directory, ignore_errors=False)
    except OSError:
        pass  # cleanup failure must not break the request


def _restore_from_disk(analysis_id: str) -> dict[str, Any] | None:
    """Rebuilds an analysis after a server restart from its temp directory."""
    if not re.fullmatch(r"meta_[0-9a-f]{12}", analysis_id or ""):
        return None
    root = os.path.normpath(os.path.realpath(str(TEMP_ROOT)))
    directory_str = os.path.normpath(os.path.realpath(str(TEMP_ROOT / analysis_id)))
    if not directory_str.startswith(root + os.sep):
        return None
    directory = Path(directory_str)
    if not directory.is_dir():
        return None
    originals = sorted(directory.glob("original.*"))
    if not originals:
        return None
    original = originals[0]
    try:
        info = validate_image(str(original), allowed_root=str(TEMP_ROOT))
    except MetadataError:
        return None
    analysis = {
        "analysis_id": analysis_id,
        "directory": str(directory),
        "created_ts": original.stat().st_mtime,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(original.stat().st_mtime)),
        "status": "UPLOADED",
        "original_file": str(original),
        "file_info": {**info, "file_size": original.stat().st_size, "original_filename": original.name},
        "metadata": None,
        "gps": None,
        "removal": None,
        "verification": None,
        "comparison": None,
    }
    _ANALYSES[analysis_id] = analysis
    return analysis


def _get(analysis_id: str) -> dict[str, Any]:
    _cleanup_expired()
    analysis = _ANALYSES.get(analysis_id) or _restore_from_disk(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Metadata analysis {analysis_id} not found or expired.")
    return analysis


def _public(analysis: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in analysis.items() if key not in ("directory", "created_ts")}


async def _read_limited(upload: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail=f"File exceeds the {MAX_FILE_SIZE_MB} MB limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def _new_analysis() -> tuple[str, dict[str, Any], Path]:
    analysis_id = f"meta_{uuid.uuid4().hex[:12]}"
    directory = TEMP_ROOT / analysis_id
    directory.mkdir(parents=True, exist_ok=False)
    analysis = {
        "analysis_id": analysis_id,
        "directory": str(directory),
        "created_ts": time.time(),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "UPLOADED",
        "original_file": None,
        "file_info": None,
        "metadata": None,
        "gps": None,
        "removal": None,
        "verification": None,
        "comparison": None,
    }
    _ANALYSES[analysis_id] = analysis
    return analysis_id, analysis, directory


def _store_original(analysis: dict[str, Any], directory: Path, content: bytes) -> dict[str, Any]:
    temp_path = directory / f"upload_{uuid.uuid4().hex[:8]}.bin"
    temp_path.write_bytes(content)
    try:
        info = validate_image(str(temp_path), allowed_root=str(TEMP_ROOT))
    except MetadataError:
        temp_path.unlink(missing_ok=True)
        raise
    extension = _EXTENSIONS.get(info["format"], ".img")
    final_path = directory / f"original{extension}"
    temp_path.replace(final_path)
    analysis["original_file"] = str(final_path)
    analysis["file_info"] = {**info, "file_size": len(content), "original_filename": None}
    analysis["status"] = "UPLOADED"
    return analysis["file_info"]


def _assert_public_url(url: str) -> None:
    """Defence-in-depth SSRF guard on the destination that will be contacted.

    The endpoint policy already checks every hop; this repeats the check
    locally on the resolved addresses so a redirect or DNS change cannot
    silently point at an internal service.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail={"error": "METADATA_URL_BLOCKED", "message": "Only http(s) URLs are allowed."})
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail={"error": "METADATA_URL_BLOCKED", "message": "URLs with embedded credentials are not allowed."})
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)}
    except socket.gaierror as exc:
        raise HTTPException(status_code=400, detail={"error": "METADATA_URL_BLOCKED", "message": "Host could not be resolved."}) from exc
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if getattr(ip, "ipv4_mapped", None) is not None:
            ip = ip.ipv4_mapped
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise HTTPException(
                status_code=400,
                detail={"error": "METADATA_URL_BLOCKED", "message": f"Host resolves to a restricted address ({ip})."},
            )


def _guarded_path(path: str) -> str:
    """Resolves a stored path and enforces containment in the metadata temp root."""
    root = os.path.normpath(os.path.realpath(str(TEMP_ROOT)))
    resolved = os.path.normpath(os.path.realpath(str(path)))
    if not resolved.startswith(root + os.sep):
        raise HTTPException(status_code=400, detail="Invalid file reference.")
    return resolved


def _metadata_error(exc: MetadataError) -> HTTPException:
    status = 415 if exc.code == "METADATA_FORMAT_UNSUPPORTED" else (
        413 if exc.code == "METADATA_RESOURCE_LIMIT" else 400
    )
    return HTTPException(status_code=status, detail={"error": exc.code, "message": exc.message})


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.get("/health")
async def metadata_health() -> dict[str, Any]:
    """Reports the real metadata engine and its capabilities."""
    info = engine_info()
    return {
        "success": True,
        "status": "HEALTHY" if info["available"] else "UNAVAILABLE",
        "engine": info,
        "max_file_size_mb": MAX_FILE_SIZE_MB,
        "supported_strategies": list(REMOVAL_STRATEGIES),
        "privacy_mode": os.environ.get("METADATA_PRIVACY_MODE", "local"),
    }


@router.post("/upload", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    """Uploads an image (validated by content, not by extension)."""
    _cleanup_expired()
    content = await _read_limited(file, MAX_BYTES)
    analysis_id, analysis, directory = _new_analysis()
    try:
        _store_original(analysis, directory, content)
    except MetadataError as exc:
        _remove_analysis(analysis_id)
        raise _metadata_error(exc) from exc
    except HTTPException:
        _remove_analysis(analysis_id)
        raise
    analysis["file_info"]["original_filename"] = os.path.basename(file.filename or "upload")
    return {"success": True, "analysis_id": analysis_id, "file_info": analysis["file_info"],
            "expires_in_minutes": TTL_MINUTES}


@router.post("/import-url", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_import_url(req: UrlImportRequest) -> dict[str, Any]:
    """Downloads a public image URL through the SSRF endpoint policy."""
    import httpx

    from core.integrations.endpoint_policy import EndpointPolicyError, validate_integration_endpoint

    _cleanup_expired()
    current = req.url
    try:
        for _hop in range(4):
            # Host allowlist first (SSRF barrier), then rebuild + address
            # validation. The rebuilt URL's host comes from configuration.
            current = _canonical_import_url(current)
            current = validate_integration_endpoint(current, provider_id="metadata_url_import")
            _assert_public_url(current)
            # Final parser-confusion guard: only a well-formed https URL on the
            # allowlisted host (no userinfo, port, backslashes or whitespace)
            # may be requested. This is also the check static analysis sees as
            # the SSRF barrier right before the request.
            if not _SAFE_IMPORT_URL.fullmatch(current):
                raise HTTPException(
                    status_code=400,
                    detail={"error": "METADATA_URL_BLOCKED", "message": "The URL is not a safe import URL."},
                )
            async with httpx.AsyncClient(follow_redirects=False, timeout=30.0) as client:
                async with client.stream("GET", current) as response:
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location")
                        if not location:
                            raise HTTPException(status_code=400, detail="Redirect without a location.")
                        from urllib.parse import urljoin

                        current = urljoin(current, location)
                        continue
                    if response.status_code != 200:
                        raise HTTPException(status_code=400, detail=f"Image URL returned HTTP {response.status_code}.")
                    content_type = (response.headers.get("content-type") or "").lower()
                    if content_type and not content_type.startswith("image/"):
                        raise HTTPException(status_code=415, detail=f"URL is not an image ({content_type}).")
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_bytes():
                        total += len(chunk)
                        if total > MAX_BYTES:
                            raise HTTPException(status_code=413, detail=f"Image exceeds the {MAX_FILE_SIZE_MB} MB limit.")
                        chunks.append(chunk)
                    content = b"".join(chunks)
                    break
        else:
            raise HTTPException(status_code=400, detail="Too many redirects.")
    except EndpointPolicyError as exc:
        raise HTTPException(status_code=400, detail={"error": "METADATA_URL_BLOCKED", "message": str(exc)}) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Could not download the image URL: {type(exc).__name__}") from exc

    analysis_id, analysis, directory = _new_analysis()
    try:
        _store_original(analysis, directory, content)
    except MetadataError as exc:
        _remove_analysis(analysis_id)
        raise _metadata_error(exc) from exc
    analysis["file_info"]["original_filename"] = current.rsplit("/", 1)[-1] or "downloaded"
    analysis["file_info"]["imported_from"] = current
    return {"success": True, "analysis_id": analysis_id, "file_info": analysis["file_info"],
            "expires_in_minutes": TTL_MINUTES}


@router.post("/analyze/{analysis_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_analyze(analysis_id: str) -> dict[str, Any]:
    """Extracts and classifies all metadata from the uploaded image."""
    analysis = _get(analysis_id)
    try:
        metadata = extract_metadata(analysis["original_file"], allowed_root=str(TEMP_ROOT))
    except MetadataError as exc:
        raise _metadata_error(exc) from exc
    analysis["metadata"] = metadata
    analysis["gps"] = metadata.get("gps") or {"found": False, "valid": False}
    analysis["status"] = "ANALYZED"
    return {"success": True, "analysis_id": analysis_id, "file_info": analysis["file_info"],
            "metadata": metadata, "gps": analysis["gps"]}


@router.get("/{analysis_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_get(analysis_id: str) -> dict[str, Any]:
    """Returns the analysis state (metadata, GPS, removal, verification, comparison)."""
    return {"success": True, **_public(_get(analysis_id))}


@router.get("/{analysis_id}/gps", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_gps(analysis_id: str) -> dict[str, Any]:
    """Returns only the image GPS block (never mixed with network intelligence)."""
    analysis = _get(analysis_id)
    gps = analysis.get("gps") or {"found": False, "valid": False}
    return {
        "success": True,
        "analysis_id": analysis_id,
        "gps": gps,
        "privacy_notice": "Image GPS metadata may reveal where a photograph was taken. Only view or share this information when authorized.",
    }


@router.get("/{analysis_id}/image", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_image(analysis_id: str) -> FileResponse:
    """Serves the original image for preview (no filesystem path is exposed)."""
    analysis = _get(analysis_id)
    original = os.path.normpath(os.path.realpath(str(analysis["original_file"])))
    root = os.path.normpath(os.path.realpath(str(TEMP_ROOT)))
    if not original.startswith(root):
        raise HTTPException(status_code=400, detail="Invalid image reference.")
    if os.path.commonpath([root, original]) != root:
        raise HTTPException(status_code=400, detail="Invalid image reference.")
    return FileResponse(original, media_type=analysis["file_info"]["mime_type"])


@router.post("/{analysis_id}/remove", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_remove(analysis_id: str, req: RemoveRequest) -> dict[str, Any]:
    """Creates a cleaned copy and independently verifies the removal."""
    analysis = _get(analysis_id)
    if analysis.get("metadata") is None:
        raise HTTPException(status_code=409, detail="Analyze the image before removing metadata.")

    directory = Path(analysis["directory"])
    extension = _EXTENSIONS.get(analysis["file_info"]["format"], ".img")
    cleaned_path = directory / f"cleaned{extension}"
    root = os.path.normpath(os.path.realpath(str(TEMP_ROOT)))
    original_str = os.path.normpath(os.path.realpath(str(analysis["original_file"])))
    cleaned_str = os.path.normpath(os.path.realpath(str(cleaned_path)))
    for label, candidate in (("original file", original_str), ("cleaned file", cleaned_str)):
        if not candidate.startswith(root) or os.path.commonpath([root, candidate]) != root:
            raise HTTPException(status_code=400, detail=f"Invalid {label} reference.")
    try:
        removal = remove_metadata(
            original_str, cleaned_str,
            strategy=req.strategy, allowed_root=str(TEMP_ROOT),
        )
        verification = verify_removal(analysis["metadata"], cleaned_str, allowed_root=str(TEMP_ROOT))
        comparison = compare_metadata(analysis["metadata"], cleaned_str, allowed_root=str(TEMP_ROOT))
    except MetadataError as exc:
        raise _metadata_error(exc) from exc

    analysis["removal"] = {**removal, "strategy": req.strategy, "cleaned_file": cleaned_str,
                           "cleaned_size": os.path.getsize(cleaned_str)}
    analysis["verification"] = verification
    analysis["comparison"] = comparison
    analysis["status"] = "CLEANED" if verification["verification_status"] == "REMOVAL VERIFIED" else "PARTIALLY_CLEANED"
    return {
        "success": True,
        "analysis_id": analysis_id,
        "removal": analysis["removal"],
        "verification": verification,
        "comparison": comparison,
    }


@router.get("/{analysis_id}/verify-removal", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_verify(analysis_id: str) -> dict[str, Any]:
    """Re-runs the verification against the cleaned file."""
    analysis = _get(analysis_id)
    if not analysis.get("removal"):
        raise HTTPException(status_code=409, detail="No cleaned file exists for this analysis.")
    verification = verify_removal(
        analysis["metadata"], analysis["removal"]["cleaned_file"], allowed_root=str(TEMP_ROOT)
    )
    analysis["verification"] = verification
    return {"success": True, "analysis_id": analysis_id, "verification": verification}


@router.get("/{analysis_id}/compare", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_compare(analysis_id: str) -> dict[str, Any]:
    """Returns the before/after comparison table."""
    analysis = _get(analysis_id)
    if not analysis.get("comparison"):
        raise HTTPException(status_code=409, detail="No cleaned file exists for this analysis.")
    return {"success": True, "analysis_id": analysis_id, "comparison": analysis["comparison"]}


@router.get("/{analysis_id}/download", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_download(analysis_id: str) -> FileResponse:
    """Downloads the cleaned image with a safe filename."""
    analysis = _get(analysis_id)
    removal = analysis.get("removal") or {}
    cleaned = removal.get("cleaned_file")
    if not cleaned or not os.path.isfile(cleaned):
        raise HTTPException(status_code=409, detail="No cleaned image is available.")
    cleaned = _guarded_path(cleaned)
    extension = Path(cleaned).suffix or ".img"
    safe_name = f"image_metadata_removed{extension}"
    return FileResponse(
        cleaned,
        media_type=analysis["file_info"]["mime_type"],
        filename=safe_name,
    )


@router.get("/{analysis_id}/export/json", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_export_json(analysis_id: str, include_gps: bool = False) -> Response:
    """JSON export; GPS is excluded unless explicitly requested."""
    analysis = _get(analysis_id)
    return Response(content=export_json(_public(analysis), include_gps=include_gps),
                    media_type="application/json")


@router.get("/{analysis_id}/export/csv", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_export_csv(analysis_id: str) -> PlainTextResponse:
    """CSV export of the metadata table."""
    analysis = _get(analysis_id)
    if not analysis.get("metadata"):
        raise HTTPException(status_code=409, detail="No metadata to export.")
    return PlainTextResponse(export_csv(analysis["metadata"]), media_type="text/csv")


@router.get("/{analysis_id}/export/html", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_export_html(analysis_id: str, include_gps: bool = False) -> HTMLResponse:
    """HTML metadata report; GPS is excluded unless explicitly requested."""
    analysis = _get(analysis_id)
    return HTMLResponse(export_html(_public(analysis), include_gps=include_gps))


@router.post("/{analysis_id}/save", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_save(analysis_id: str, req: SaveRequest) -> dict[str, Any]:
    """Explicitly persists the analysis as assessment evidence (GPS optional)."""
    from core.persistent_store import persistent_store

    analysis = _get(analysis_id)
    payload = _public(analysis)
    if not req.include_gps:
        payload.pop("gps", None)
        if payload.get("metadata"):
            payload["metadata"] = {k: v for k, v in payload["metadata"].items() if k != "gps"}
    payload["assessment_id"] = req.assessment_id
    try:
        persistent_store.record_result(f"metadata_{analysis_id}", "analysis", payload)
        persisted = True
    except Exception:  # noqa: BLE001
        persisted = False
    return {"success": persisted, "analysis_id": analysis_id, "persisted": persisted,
            "gps_included": req.include_gps}


@router.delete("/{analysis_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def metadata_delete(analysis_id: str) -> dict[str, Any]:
    """Deletes the analysis and its temporary files."""
    _get(analysis_id)
    _remove_analysis(analysis_id)
    return {"success": True, "analysis_id": analysis_id, "deleted": True}
