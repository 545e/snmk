"""
SNMK Metadata Intelligence Engine
=================================
Inspects, classifies and removes image metadata.

Two engines are supported, in priority order:

1. ``exiftool`` - full format coverage when the binary is installed.
2. ``libvips``   - built-in fallback (JPEG/PNG/TIFF/WebP) using libvips's EXIF
                  support. It can read, rewrite and strip EXIF/GPS/ICC/XMP
                  metadata but has narrower format coverage.

The active engine is reported by :func:`engine_info`; nothing is hardcoded.

Rules enforced here:

* the original file is never modified;
* values are normalized and serial numbers masked by default;
* GPS is converted to decimal degrees and DMS but never invented;
* removal is always verified by a fresh extraction of the cleaned file.
"""

from __future__ import annotations

import csv
import html
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile  # nosec B404 - used only with fixed argv lists
from datetime import datetime, timezone
from typing import Any

from core.image_codec import clean_copy, exif_groups, read_image, tag_name, value_of
from core.error_sanitizer import safe_log_text

MAX_FILE_SIZE_MB = int(os.environ.get("METADATA_MAX_FILE_SIZE_MB", "50"))
MAX_PIXELS = int(os.environ.get("METADATA_MAX_PIXELS", "80000000"))
EXIFTOOL_TIMEOUT = 30

_IMAGE_FORMATS = {"JPEG", "PNG", "TIFF", "WEBP", "GIF", "BMP", "MPO", "HEIC", "HEIF", "AVIF"}

# Metadata groups a user can remove selectively.
REMOVAL_STRATEGIES = ("all", "gps", "exif", "camera", "copyright", "xmp", "iptc")

_SENSITIVE_TAG = re.compile(r"(serial|owner|author|artist|copyright|credit|contact|email|phone)", re.I)
_GPS_TAG_NAMES = {
    "GPSLatitude", "GPSLongitude", "GPSAltitude", "GPSAltitudeRef", "GPSDateStamp",
    "GPSTimeStamp", "GPSSpeed", "GPSSpeedRef", "GPSImgDirection", "GPSImgDirectionRef",
    "GPSLatitudeRef", "GPSLongitudeRef", "GPSDestLatitude", "GPSDestLongitude",
    "GPSDestBearing", "GPSDestDistance", "GPSProcessingMethod", "GPSDate",
}


class MetadataError(Exception):
    """A metadata operation failed (code is one of the documented categories)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Engine discovery
# ---------------------------------------------------------------------------

def _contained_path(path: str, allowed_root: str | None = None) -> str:
    """Canonicalizes a path and enforces containment in ``allowed_root``.

    Uses the normalized-prefix pattern (realpath + normpath + startswith),
    which is the containment check static analyzers recognize as safe.
    """
    resolved = os.path.normpath(os.path.realpath(str(path)))
    if allowed_root:
        root = os.path.normpath(os.path.realpath(str(allowed_root)))
        if resolved != root and not resolved.startswith(root + os.sep):
            raise MetadataError("METADATA_UNAUTHORIZED", "Path is outside the allowed directory.")
    return resolved


def _find_exiftool() -> str | None:
    path = shutil.which("exiftool")
    if path:
        return path
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "bin", "exiftool.exe"),
        r"C:\Program Files\ExifTool\exiftool.exe",
        os.path.expanduser(r"~\AppData\Local\Programs\ExifTool\ExifTool.exe"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def engine_info() -> dict[str, Any]:
    """Reports the active engine and its real capabilities."""
    exiftool = _find_exiftool()
    libvips_version = None
    try:
        import pyvips

        libvips_version = ".".join(str(pyvips.version(i)) for i in range(3))
    except Exception:  # noqa: BLE001
        libvips_version = None

    if exiftool:
        version = "unknown"
        try:
            proc = subprocess.run(  # nosec B603 - fixed argv list, shell is never used
                [exiftool, "-ver"], capture_output=True, text=True, timeout=EXIFTOOL_TIMEOUT
            )
            version = (proc.stdout or "").strip() or "unknown"
        except (OSError, subprocess.SubprocessError) as exc:
            version = f"unknown ({type(exc).__name__})"
        return {
            "available": True,
            "engine": "exiftool",
            "version": version,
            "path": exiftool,
            "read_formats": sorted(_IMAGE_FORMATS),
            "write_formats": sorted(_IMAGE_FORMATS),
            "limitations": ["Removal is format-dependent; verification always re-reads the output."],
            "libvips_version": libvips_version,
        }

    if libvips_version:
        return {
            "available": True,
            "engine": "libvips",
            "version": libvips_version,
            "path": None,
            "read_formats": ["JPEG", "PNG", "TIFF", "WEBP", "GIF", "BMP"],
            "write_formats": ["JPEG", "PNG", "TIFF", "WEBP"],
            "limitations": [
                "ExifTool is not installed; libvips is the fallback engine.",
                "HEIC/HEIF/AVIF and RAW formats are not supported by this engine.",
                "Selective EXIF removal re-encodes the image.",
            ],
            "libvips_version": libvips_version,
        }

    return {
        "available": False,
        "engine": None,
        "version": None,
        "path": None,
        "read_formats": [],
        "write_formats": [],
        "limitations": ["Neither ExifTool nor libvips is available."],
        "libvips_version": None,
    }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_image(path: str, allowed_root: str | None = None) -> dict[str, Any]:
    """Validates size, integrity, format and dimensions from the actual bytes."""
    path = _contained_path(path, allowed_root)
    size = os.path.getsize(path)
    if size > MAX_FILE_SIZE_MB * 1024 * 1024:
        raise MetadataError("METADATA_RESOURCE_LIMIT", f"File exceeds {MAX_FILE_SIZE_MB} MB.")
    if size == 0:
        raise MetadataError("METADATA_INVALID_FILE", "File is empty.")

    try:
        _, image, fmt, width, height, mode = read_image(path, MAX_FILE_SIZE_MB * 1024 * 1024, MAX_PIXELS)
        if fmt not in _IMAGE_FORMATS:
            raise MetadataError("METADATA_FORMAT_UNSUPPORTED", f"Unsupported image format: {fmt}")
        if image is not None:
            image.avg()
        return {"format": fmt, "width": width, "height": height, "mode": mode,
                "mime_type": "image/" + fmt.lower(), "file_size": size}
    except OverflowError as exc:
        raise MetadataError("METADATA_RESOURCE_LIMIT", str(exc)) from exc
    except MetadataError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise MetadataError("METADATA_INVALID_FILE", f"Not a valid image: {safe_log_text(exc)}") from exc


# ---------------------------------------------------------------------------
# Extraction (libvips engine)
# ---------------------------------------------------------------------------

def _normalize_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<binary {len(value)} bytes>"
    if isinstance(value, tuple):
        return [_normalize_value(v) for v in value]
    if isinstance(value, (list,)) :
        return [_normalize_value(v) for v in value]
    if hasattr(value, "numerator") and hasattr(value, "denominator"):
        return round(float(value), 6)
    if isinstance(value, (int, float, str, bool)) or value is None:
        return value
    return str(value)[:300]


def _tag_category(name: str, group: str) -> str:
    if group == "GPS" or name in _GPS_TAG_NAMES or name.startswith("GPS"):
        return "GPS"
    lower = name.lower()
    if any(k in lower for k in ("make", "model", "lens", "iso", "exposure", "aperture", "fnumber",
                                "focal", "flash", "metering", "whitebalance", "shutter", "serial")):
        return "Camera"
    if "date" in lower or "time" in lower:
        return "Date & Time"
    if any(k in lower for k in ("copyright", "artist", "creator", "rights", "credit", "owner")):
        return "Copyright"
    if any(k in lower for k in ("software", "processing", "hostcomputer", "comment", "description")):
        return "Software & Editing"
    return "Other"


def _rational_to_degrees(value: Any) -> float | None:
    try:
        parts = list(value)
        if len(parts) != 3:
            return None
        degrees, minutes, seconds = (float(p) for p in parts)
        return degrees + minutes / 60.0 + seconds / 3600.0
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _decimal_to_dms(value: float, positive: str, negative: str) -> str:
    hemisphere = positive if value >= 0 else negative
    value = abs(value)
    degrees = int(value)
    minutes_float = (value - degrees) * 60
    minutes = int(minutes_float)
    seconds = (minutes_float - minutes) * 60
    return f"{degrees}° {minutes}' {seconds:.2f}\" {hemisphere}"


def _gps_block(gps_ifd: dict[int, Any]) -> dict[str, Any]:
    named = {tag_name("GPS", key): value_of(value) for key, value in gps_ifd.items()}
    latitude = _rational_to_degrees(named.get("GPSLatitude"))
    longitude = _rational_to_degrees(named.get("GPSLongitude"))
    lat_ref = str(named.get("GPSLatitudeRef") or "N").upper()
    lon_ref = str(named.get("GPSLongitudeRef") or "E").upper()
    if latitude is not None and lat_ref.startswith("S"):
        latitude = -latitude
    if longitude is not None and lon_ref.startswith("W"):
        longitude = -longitude

    valid = (
        latitude is not None and longitude is not None
        and -90.0 <= latitude <= 90.0 and -180.0 <= longitude <= 180.0
        and not (latitude == 0.0 and longitude == 0.0)
    )
    altitude = named.get("GPSAltitude")
    return {
        "found": bool(named),
        "valid": valid,
        "latitude": round(latitude, 7) if valid else None,
        "longitude": round(longitude, 7) if valid else None,
        "latitude_dms": _decimal_to_dms(latitude, "N", "S") if valid else None,
        "longitude_dms": _decimal_to_dms(longitude, "E", "W") if valid else None,
        "altitude": _normalize_value(altitude) if altitude is not None else None,
        "altitude_ref": _normalize_value(named.get("GPSAltitudeRef")),
        "timestamp": " ".join(str(x) for x in (named.get("GPSDateStamp"), named.get("GPSTimeStamp")) if x) or None,
        "raw": {k: _normalize_value(v) for k, v in sorted(named.items())},
    }


def extract_metadata(path: str, mask_serials: bool = True, allowed_root: str | None = None) -> dict[str, Any]:
    """Extracts and classifies metadata using the active engine."""
    info = engine_info()
    if not info["available"]:
        raise MetadataError("METADATA_ENGINE_UNAVAILABLE", "No metadata engine is available.")
    path = _contained_path(path, allowed_root)
    if info["engine"] == "exiftool":
        return _extract_with_exiftool(path, info, mask_serials)
    return _extract_with_libvips(path, info, mask_serials, allowed_root)


def _extract_with_exiftool(path: str, info: dict[str, Any], mask_serials: bool) -> dict[str, Any]:
    exiftool = info["path"]
    proc = subprocess.run(  # nosec B603 - fixed argv list, shell is never used
        [exiftool, "-json", "-G1", "-a", "-u", "--", path],
        capture_output=True, text=True, timeout=EXIFTOOL_TIMEOUT,
    )
    if proc.returncode not in (0, 1):
        raise MetadataError("METADATA_PARSE_FAILED", "ExifTool could not read the file.")
    try:
        raw = json.loads(proc.stdout or "[]")[0]
    except (ValueError, IndexError) as exc:
        raise MetadataError("METADATA_PARSE_FAILED", "ExifTool returned unreadable output.") from exc

    entries = []
    for key, value in raw.items():
        if key in ("SourceFile", "ExifToolVersion"):
            continue
        group, _, name = key.partition(":")
        name = name or group
        group = group if name != group else "File"
        display = _normalize_value(value)
        if mask_serials and "serial" in name.lower():
            display = "[MASKED]"
        category = _tag_category(name, group)
        entries.append({
            "category": category, "group": group, "tag": name,
            "raw_value": _normalize_value(value), "formatted_value": display,
            "sensitive": bool(_SENSITIVE_TAG.search(name)),
        })

    # GPS values must be read numerically (-n): ExifTool's default output is
    # a formatted string like `12 deg 30' 30.00" N`, which cannot be converted.
    gps = _gps_from_exiftool(exiftool, path)
    return {
        "engine": info, "entries": entries, "gps": gps,
        "categories": sorted({e["category"] for e in entries}),
        "counts": {category: sum(1 for e in entries if e["category"] == category)
                   for category in sorted({e["category"] for e in entries})},
    }


def _gps_from_exiftool(exiftool: str, path: str) -> dict[str, Any]:
    """Reads GPS tags numerically so decimal degrees are real, not guessed."""
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv list, shell is never used
            [exiftool, "-json", "-n", "-a", "-G1", "-GPS:all", "--", path],
            capture_output=True, text=True, timeout=EXIFTOOL_TIMEOUT,
        )
        raw = json.loads(proc.stdout or "[]")[0]
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return {"found": False, "valid": False}

    raw.pop("SourceFile", None)
    if not raw:
        return {"found": False, "valid": False}

    # Normalise "GPS:GPSLatitude" -> "GPSLatitude" (group names vary).
    values = {key.split(":", 1)[-1]: value for key, value in raw.items()}
    try:
        latitude = float(values.get("GPSLatitude") or 0)
        longitude = float(values.get("GPSLongitude") or 0)
    except (TypeError, ValueError):
        return {"found": True, "valid": False, "raw": {k: _normalize_value(v) for k, v in values.items()}}

    if str(values.get("GPSLatitudeRef", "N")).upper().startswith("S"):
        latitude = -latitude
    if str(values.get("GPSLongitudeRef", "E")).upper().startswith("W"):
        longitude = -longitude
    valid = (
        -90 <= latitude <= 90 and -180 <= longitude <= 180
        and not (latitude == 0 and longitude == 0)
    )
    return {
        "found": True,
        "valid": valid,
        "latitude": round(latitude, 7) if valid else None,
        "longitude": round(longitude, 7) if valid else None,
        "latitude_dms": _decimal_to_dms(latitude, "N", "S") if valid else None,
        "longitude_dms": _decimal_to_dms(longitude, "E", "W") if valid else None,
        "altitude": values.get("GPSAltitude"),
        "timestamp": values.get("GPSDateTime"),
        "raw": {k: _normalize_value(v) for k, v in values.items()},
    }


def _extract_with_libvips(
    path: str, info: dict[str, Any], mask_serials: bool, allowed_root: str | None = None
) -> dict[str, Any]:

    # Inline, unconditional containment guard before any filesystem access.
    root = os.path.normpath(os.path.realpath(str(allowed_root or tempfile.gettempdir())))
    path = os.path.normpath(os.path.realpath(str(path)))
    if not path.startswith(root + os.sep):
        raise MetadataError("METADATA_UNAUTHORIZED", "Path is outside the allowed directory.")

    entries: list[dict[str, Any]] = []
    gps: dict[str, Any] = {"found": False, "valid": False}

    data, image, fmt, width, height, mode = read_image(path, MAX_FILE_SIZE_MB * 1024 * 1024, MAX_PIXELS)
    file_entries = [
        ("File", "FileName", os.path.basename(path)),
        ("File", "FileSize", os.path.getsize(path)),
        ("File", "ImageFormat", fmt),
        ("File", "ImageMode", mode),
        ("File", "ImageWidth", width),
        ("File", "ImageHeight", height),
    ]
    for group, tag, value in file_entries:
        entries.append({
            "category": "File & Image", "group": group, "tag": tag,
            "raw_value": _normalize_value(value), "formatted_value": str(value),
            "sensitive": False,
        })

    groups = exif_groups(data, image, fmt)
    for group, ifd_name in (("0th", "IFD0"), ("Exif", "Exif"), ("Interop", "Interop")):
        for tag_id, value in groups.get(group, {}).items():
            name = tag_name(group, tag_id)
            value = value_of(value)
            display = _normalize_value(value)
            if mask_serials and "serial" in name.lower():
                display = "[MASKED]"
            entries.append({
                "category": _tag_category(name, ifd_name),
                "group": ifd_name,
                "tag": name,
                "raw_value": _normalize_value(value),
                "formatted_value": display,
                "sensitive": bool(_SENSITIVE_TAG.search(name)),
            })

    gps_ifd = groups.get("GPS")
    if gps_ifd:
        gps = _gps_block(gps_ifd)
        for name, value in sorted(gps["raw"].items()):
            entries.append({
                "category": "GPS", "group": "GPS", "tag": name,
                "raw_value": value, "formatted_value": str(value),
                "sensitive": True,
            })

    # Non-EXIF embedded metadata (XMP / IPTC / ICC / comments).
    fields = image.get_fields() if image is not None else []
    extras = {
        "ICC Profile": "icc-profile-data" in fields,
        "XMP Packet": "xmp-data" in fields,
        "Photoshop/IPTC": "iptc-data" in fields or "photoshop-data" in fields,
        "Embedded Comment": any("comment" in field.lower() for field in fields),
    }
    for name, present in extras.items():
        if present:
            entries.append({
                "category": "Other Embedded", "group": "Embedded", "tag": name,
                "raw_value": "present", "formatted_value": "present", "sensitive": False,
            })

    categories = sorted({e["category"] for e in entries})
    return {
        "engine": info,
        "entries": entries,
        "gps": gps,
        "categories": categories,
        "counts": {c: sum(1 for e in entries if e["category"] == c) for c in categories},
    }


# ---------------------------------------------------------------------------
# Removal
# ---------------------------------------------------------------------------

def _strip_jpeg_segments(data: bytes, drop_app1: bool, drop_app2: bool, drop_app13: bool, drop_com: bool) -> bytes:
    """Losslessly removes metadata segments from a JPEG byte stream."""
    if not data.startswith(b"\xff\xd8"):
        raise MetadataError("METADATA_FORMAT_UNSUPPORTED", "Not a JPEG stream.")
    out = bytearray(b"\xff\xd8")
    index = 2
    while index < len(data) - 1:
        if data[index] != 0xFF:
            out.extend(data[index:])
            break
        marker = data[index + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            out.extend(data[index:index + 2])
            index += 2
            continue
        if marker == 0xDA:  # start of scan: keep everything after
            out.extend(data[index:])
            break
        if index + 4 > len(data):
            break
        length = struct.unpack(">H", data[index + 2:index + 4])[0]
        segment = data[index:index + 2 + length]
        drop = (
            (drop_app1 and marker == 0xE1)
            or (drop_app2 and marker == 0xE2)
            or (drop_app13 and marker == 0xED)
            or (drop_com and marker == 0xFE)
        )
        if not drop:
            out.extend(segment)
        index += 2 + length
    return bytes(out)


def _strip_png_chunks(data: bytes, drop_all_text: bool) -> bytes:
    """Losslessly removes metadata chunks from a PNG stream."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise MetadataError("METADATA_FORMAT_UNSUPPORTED", "Not a PNG stream.")
    drop_types = {b"eXIf", b"tEXt", b"iTXt", b"zTXt", b"iCCP", b"tIME"} if drop_all_text else {b"eXIf"}
    out = bytearray(data[:8])
    index = 8
    while index + 8 <= len(data):
        length = struct.unpack(">I", data[index:index + 4])[0]
        chunk_type = data[index + 4:index + 8]
        chunk = data[index:index + 12 + length]
        if chunk_type not in drop_types:
            out.extend(chunk)
        index += 12 + length
        if chunk_type == b"IEND":
            break
    return bytes(out)


def remove_metadata(
    source: str,
    destination: str,
    strategy: str = "all",
    allowed_root: str | None = None,
) -> dict[str, Any]:
    """Writes a cleaned copy. The source file is never touched."""

    # Inline, unconditional containment guards: both paths must stay inside
    # the allowed root before any file is opened.
    root = os.path.normpath(os.path.realpath(str(allowed_root or tempfile.gettempdir())))
    source = os.path.normpath(os.path.realpath(str(source)))
    if not source.startswith(root + os.sep):
        raise MetadataError("METADATA_UNAUTHORIZED", "Source is outside the allowed directory.")
    destination = os.path.normpath(os.path.realpath(str(destination)))
    if not destination.startswith(root + os.sep):
        raise MetadataError("METADATA_UNAUTHORIZED", "Destination is outside the allowed directory.")
    strategy = (strategy or "all").lower()
    if strategy not in REMOVAL_STRATEGIES:
        raise MetadataError("METADATA_INVALID_FILE", f"Unknown removal strategy: {strategy}")
    if os.path.abspath(source) == os.path.abspath(destination):
        raise MetadataError("METADATA_REMOVAL_FAILED", "Refusing to overwrite the original file.")

    validate_image(source, root)
    raw, image, fmt, _, _, _ = read_image(source, MAX_FILE_SIZE_MB * 1024 * 1024, MAX_PIXELS)
    if strategy == "all" and fmt == "JPEG":
        cleaned = _strip_jpeg_segments(raw, True, True, True, True)
        method = "jpeg_segment_strip"
    elif strategy == "all" and fmt == "PNG":
        cleaned = _strip_png_chunks(raw, True)
        method = "png_chunk_strip"
    else:
        cleaned = clean_copy(raw, image, fmt, strategy)
        method = "libvips"
    if os.path.exists(destination) and os.path.samefile(source, destination):
        raise MetadataError("METADATA_REMOVAL_FAILED", "Refusing to overwrite original file.")
    with open(destination, "wb") as stream:
        stream.write(cleaned)
    return {"strategy": strategy, "method": method, "format": fmt}


# ---------------------------------------------------------------------------
# Verification & comparison
# ---------------------------------------------------------------------------

def verify_removal(
    original_metadata: dict[str, Any],
    cleaned_path: str,
    allowed_root: str | None = None,
) -> dict[str, Any]:
    """Re-reads the cleaned file and classifies what was actually removed."""
    cleaned = extract_metadata(cleaned_path, mask_serials=False, allowed_root=allowed_root)
    original_keys = {(e["group"], e["tag"]) for e in original_metadata.get("entries", [])}
    cleaned_entries = cleaned.get("entries", [])
    cleaned_keys = {(e["group"], e["tag"]) for e in cleaned_entries}

    sensitive_remaining = [
        {"group": e["group"], "tag": e["tag"]}
        for e in cleaned_entries
        if e.get("sensitive") or e["category"] == "GPS"
    ]
    gps_remaining = bool(cleaned.get("gps", {}).get("found"))
    removed = sorted(original_keys - cleaned_keys)
    preserved = sorted(original_keys & cleaned_keys)

    if not sensitive_remaining and not gps_remaining:
        status = "REMOVAL VERIFIED"
    else:
        status = "SOME METADATA REMAINS"

    return {
        "verification_status": status,
        "original_count": len(original_keys),
        "cleaned_count": len(cleaned_keys),
        "removed_count": len(removed),
        "preserved_count": len(preserved),
        "removed": [{"group": g, "tag": t} for g, t in removed],
        "preserved": [{"group": g, "tag": t} for g, t in preserved],
        "sensitive_remaining": sensitive_remaining,
        "gps_remaining": gps_remaining,
        "engine": cleaned.get("engine", {}).get("engine"),
        "limitations": (cleaned.get("engine") or {}).get("limitations", []),
    }


def compare_metadata(original: dict[str, Any], cleaned_path: str, allowed_root: str | None = None) -> dict[str, Any]:
    """Field-by-field before/after table for the comparison view."""
    cleaned = extract_metadata(cleaned_path, mask_serials=False, allowed_root=allowed_root)
    original_map = {(e["group"], e["tag"]): e for e in original.get("entries", [])}
    cleaned_map = {(e["group"], e["tag"]): e for e in cleaned.get("entries", [])}

    rows = []
    for key in sorted(set(original_map) | set(cleaned_map)):
        before = original_map.get(key)
        after = cleaned_map.get(key)
        if before and not after:
            outcome = "Removed"
        elif not before and after:
            outcome = "Changed"
        elif before["formatted_value"] == after["formatted_value"]:
            outcome = "Preserved"
        else:
            outcome = "Changed"
        rows.append({
            "group": key[0],
            "tag": key[1],
            "original_value": before["formatted_value"] if before else None,
            "cleaned_value": after["formatted_value"] if after else None,
            "result": outcome,
            "sensitive": bool((before or after or {}).get("sensitive")),
        })

    return {
        "gps_before": original.get("gps"),
        "gps_after": cleaned.get("gps"),
        "original_count": len(original_map),
        "cleaned_count": len(cleaned_map),
        "rows": rows,
        "summary": {
            outcome: sum(1 for r in rows if r["result"] == outcome)
            for outcome in ("Removed", "Preserved", "Changed")
        },
    }


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

def export_json(analysis: dict[str, Any], include_gps: bool = False) -> str:
    payload = dict(analysis)
    if not include_gps:
        payload = {k: v for k, v in payload.items() if k != "gps"}
    return json.dumps(payload, indent=2, default=str)


def export_csv(metadata: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Category", "Group", "Tag", "Raw Value", "Formatted Value", "Sensitive"])
    for entry in metadata.get("entries", []):
        writer.writerow([
            entry["category"], entry["group"], entry["tag"],
            entry["raw_value"], entry["formatted_value"], entry["sensitive"],
        ])
    return buffer.getvalue()


def export_html(analysis: dict[str, Any], include_gps: bool = False) -> str:
    metadata = analysis.get("metadata") or {}
    gps = metadata.get("gps") or {}
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(e['category']))}</td>"
        f"<td>{html.escape(str(e['group']))}</td>"
        f"<td>{html.escape(str(e['tag']))}</td>"
        f"<td>{html.escape(str(e['formatted_value']))}</td>"
        "</tr>"
        for e in metadata.get("entries", [])
    )
    gps_html = ""
    if include_gps and gps.get("valid"):
        gps_html = (
            f"<h2>GPS</h2><p>Latitude {gps['latitude']} ({gps['latitude_dms']})<br>"
            f"Longitude {gps['longitude']} ({gps['longitude_dms']})<br>"
            f"Altitude {html.escape(str(gps.get('altitude')))}</p>"
        )
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SNMK Metadata Report</title>
<style>body{{font-family:Arial,sans-serif;background:#0b0f17;color:#e6edf3;padding:24px}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #334155;padding:6px 8px;text-align:left;font-size:12.5px}}
th{{background:#1e293b}}</style></head>
<body>
<h1>SNMK Metadata Intelligence Report</h1>
<p>Analysis: {html.escape(str(analysis.get('analysis_id')))} · Generated: {datetime.now(timezone.utc).isoformat()}</p>
{gps_html}
<h2>Metadata ({len(metadata.get('entries', []))} entries)</h2>
<table><thead><tr><th>Category</th><th>Group</th><th>Tag</th><th>Value</th></tr></thead>
<tbody>{rows}</tbody></table>
</body></html>"""
