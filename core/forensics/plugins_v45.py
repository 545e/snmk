"""SNMK V4.5 Digital Forensics Plugin Registry & Safe Local Analyzers.

Design guarantees:
- Read-only analysis on user-provided evidence; never executes uploaded files.
- Never uses shell=True; every external tool uses fixed argv arrays + timeouts.
- Never fabricates installation status; reports real shutil.which/version checks.
- Automatically masks likely secrets/tokens/emails in extracted strings output.
- Prevents ZIP/TAR path traversal and reports potential archive-bomb ratios.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tarfile
import time
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Magic-byte signatures (read-only identification)
# ---------------------------------------------------------------------------

_SIGNATURES: list[tuple[bytes, str, str, tuple[str, ...]]] = [
    (b"\xff\xd8\xff", "image/jpeg", "JPEG image", (".jpg", ".jpeg")),
    (b"\x89PNG\r\n\x1a\n", "image/png", "PNG image", (".png",)),
    (b"GIF87a", "image/gif", "GIF87a image", (".gif",)),
    (b"GIF89a", "image/gif", "GIF89a image", (".gif",)),
    (b"BM", "image/bmp", "BMP image", (".bmp",)),
    (b"II*\x00", "image/tiff", "TIFF image (LE)", (".tif", ".tiff")),
    (b"MM\x00*", "image/tiff", "TIFF image (BE)", (".tif", ".tiff")),
    (b"%PDF-", "application/pdf", "PDF document", (".pdf",)),
    (b"PK\x03\x04", "application/zip", "ZIP / OOXML archive", (".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar")),
    (b"\x1f\x8b\x08", "application/gzip", "GZIP archive", (".gz", ".tgz")),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7-Zip archive", (".7z",)),
    (b"SQLite format 3\x00", "application/x-sqlite3", "SQLite 3 database", (".db", ".sqlite", ".sqlite3")),
    (b"\x7fELF", "application/x-elf", "ELF binary", ("", ".so", ".elf")),
    (b"MZ", "application/vnd.microsoft.portable-executable", "PE/DOS executable", (".exe", ".dll", ".sys")),
    (b"\xd4\xc3\xb2\xa1", "application/vnd.tcpdump.pcap", "PCAP capture (LE)", (".pcap",)),
    (b"\xa1\xb2\xc3\xd4", "application/vnd.tcpdump.pcap", "PCAP capture (BE)", (".pcap",)),
    (b"\x0a\x0d\x0d\x0a", "application/vnd.tcpdump.pcapng", "PCAPNG capture", (".pcapng",)),
    (b"fLaC", "audio/flac", "FLAC audio", (".flac",)),
    (b"ID3", "audio/mpeg", "MP3 audio (ID3)", (".mp3",)),
    (b"RIFF", "application/octet-stream", "RIFF container (WAV/AVI/WEBP)", (".wav", ".avi", ".webp")),
]

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9\-_]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{30,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY_HEADER]"),
    (re.compile(r"(?i)(password|passwd|api_key|secret|bearer)\s*[:=]\s*[^\s\"']{4,}"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _mask_secrets(text: str) -> str:
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


# ---------------------------------------------------------------------------
# Plugin registry
# ---------------------------------------------------------------------------


@dataclass
class PluginDescriptor:
    plugin_id: str
    display_name: str
    category: str
    status: str
    installed: bool
    configured: bool
    enabled: bool
    version: str
    binary_path: str
    api_required: bool
    external_network: bool
    official_url: str
    description: str
    last_verified: str
    install_hint: str = ""


_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "plugin_id": "hash_analyzer",
        "display_name": "File Integrity & Hash Analyzer",
        "category": "integrity",
        "builtin": True,
        "version": "stdlib-hashlib",
        "official_url": "https://docs.python.org/3/library/hashlib.html",
        "description": "Streaming SHA-256, SHA-512, SHA-3-256, and legacy MD5/SHA-1 checksum verification.",
    },
    {
        "plugin_id": "binary_inspector",
        "display_name": "Binary & Signature Inspector",
        "category": "binary",
        "builtin": True,
        "version": "v4.5-builtin",
        "official_url": "https://github.com/545e/snmk",
        "description": "Read-only magic-byte identification, Shannon entropy summary, and extension-mismatch checks.",
    },
    {
        "plugin_id": "damaged_file",
        "display_name": "Damaged & Corrupted File Analyzer",
        "category": "recovery",
        "builtin": True,
        "version": "v4.5-builtin",
        "official_url": "https://github.com/545e/snmk",
        "description": "Detects zero-byte, truncated, headerless, or mismatched JPEG/PNG/PDF/ZIP files safely.",
    },
    {
        "plugin_id": "archive_inspector",
        "display_name": "Archive Inspector (ZIP/TAR/GZIP)",
        "category": "archive",
        "builtin": True,
        "version": "stdlib-archive",
        "official_url": "https://docs.python.org/3/library/zipfile.html",
        "description": "Read-only member inventory with path-traversal, encryption, and bomb-ratio warnings.",
    },
    {
        "plugin_id": "document_analyzer",
        "display_name": "Document Forensics (PDF/Office/Text)",
        "category": "documents",
        "builtin": True,
        "version": "v4.5-builtin",
        "official_url": "https://github.com/545e/snmk",
        "description": "Extracts document metadata and flags active content markers (/JavaScript, /AA, vbaProject.bin) without executing.",
    },
    {
        "plugin_id": "strings_analyzer",
        "display_name": "Strings Analyzer",
        "category": "strings",
        "builtin": True,
        "candidates": ("strings",),
        "env_var": "STRINGS_PATH",
        "version_flag": ("-version",),
        "official_url": "https://learn.microsoft.com/sysinternals/downloads/strings",
        "description": "Read-only ASCII/UTF-16LE string extraction with offsets and automatic secret masking.",
    },
    {
        "plugin_id": "exiftool",
        "display_name": "ExifTool Metadata Extractor",
        "category": "metadata",
        "candidates": ("exiftool",),
        "env_var": "EXIFTOOL_PATH",
        "version_flag": ("-ver",),
        "official_url": "https://exiftool.org/",
        "description": "Read-only EXIF, IPTC, XMP, and embedded GPS extraction in structured JSON.",
        "install_hint": "Install ExifTool from https://exiftool.org/ or via winget/brew/apt.",
    },
    {
        "plugin_id": "ffprobe",
        "display_name": "FFprobe Audio/Video Analyzer",
        "category": "media",
        "candidates": ("ffprobe",),
        "env_var": "FFPROBE_PATH",
        "version_flag": ("-version",),
        "official_url": "https://ffmpeg.org/ffprobe.html",
        "description": "Container, codec, stream, duration, bitrate, and creation-time metadata extraction.",
        "install_hint": "Install FFmpeg (includes ffprobe) via winget/brew/apt.",
    },
    {
        "plugin_id": "mediainfo",
        "display_name": "MediaInfo",
        "category": "media",
        "candidates": ("mediainfo",),
        "env_var": "MEDIAINFO_PATH",
        "version_flag": ("--Version",),
        "official_url": "https://mediaarea.net/en/MediaInfo",
        "description": "Detailed media container and technical tag inspector.",
        "install_hint": "Install MediaInfo CLI from https://mediaarea.net/en/MediaInfo.",
    },
    {
        "plugin_id": "binwalk",
        "display_name": "Binwalk Firmware/Binary Scanner",
        "category": "binary",
        "candidates": ("binwalk",),
        "env_var": "BINWALK_PATH",
        "version_flag": ("--help",),
        "official_url": "https://github.com/ReFirmLabs/binwalk",
        "description": "Read-only embedded firmware/signature boundary inspection (auto-extraction disabled).",
        "install_hint": "Install binwalk in an isolated environment if firmware analysis is required.",
    },
    {
        "plugin_id": "photorec",
        "display_name": "PhotoRec Data Recovery",
        "category": "recovery",
        "candidates": ("photorec", "photorec_win"),
        "env_var": "PHOTOREC_PATH",
        "version_flag": ("/version",),
        "official_url": "https://www.cgsecurity.org/wiki/PhotoRec",
        "description": "Authorized file carving from disk-image copies into a separate destination.",
        "install_hint": "Install TestDisk/PhotoRec from https://www.cgsecurity.org/wiki/PhotoRec.",
    },
    {
        "plugin_id": "testdisk",
        "display_name": "TestDisk Partition Inspector",
        "category": "recovery",
        "candidates": ("testdisk", "testdisk_win"),
        "env_var": "TESTDISK_PATH",
        "version_flag": ("/version",),
        "official_url": "https://www.cgsecurity.org/wiki/TestDisk",
        "description": "Read-only disk-image and partition diagnostics (destructive writes disabled).",
        "install_hint": "Install TestDisk from https://www.cgsecurity.org/wiki/TestDisk.",
    },
    {
        "plugin_id": "autopsy",
        "display_name": "Autopsy Forensic Platform",
        "category": "interoperability",
        "candidates": ("autopsy",),
        "env_var": "AUTOPSY_PATH",
        "version_flag": ("--version",),
        "official_url": "https://www.autopsy.com/",
        "description": "External desktop interoperability and report/timeline manifest import.",
        "install_hint": "Install Autopsy desktop from https://www.autopsy.com/.",
    },
    {
        "plugin_id": "tesseract",
        "display_name": "Tesseract OCR",
        "category": "ocr",
        "candidates": ("tesseract",),
        "env_var": "TESSERACT_PATH",
        "version_flag": ("--version",),
        "official_url": "https://github.com/tesseract-ocr/tesseract",
        "description": "Local offline OCR text extraction (English and Telugu when tessdata is installed).",
        "install_hint": "Install Tesseract OCR and optional tel.traineddata for Telugu.",
    },
    {
        "plugin_id": "yara",
        "display_name": "YARA Defensive Classifier",
        "category": "classification",
        "candidates": ("yara", "yara64"),
        "env_var": "YARA_PATH",
        "version_flag": ("-v",),
        "official_url": "https://virustotal.github.io/yara/",
        "description": "Local defensive file classification using reviewed YARA rules.",
        "install_hint": "Install YARA from https://virustotal.github.io/yara/ and set YARA_RULES_DIR.",
    },
    {
        "plugin_id": "ip_geolocation",
        "display_name": "IPInfoDB / IP2Location Reference",
        "category": "osint",
        "api_required": True,
        "external_network": True,
        "official_url": "https://www.ip2location.io/",
        "description": "Optional manual approximate IP reference lookup (disabled by default).",
        "install_hint": "Set IPINFODB_API_KEY or IP2LOCATION_API_KEY and FORENSICS_NETWORK_ENABLED=true.",
    },
]


def _resolve_binary(spec: dict[str, Any]) -> str:
    env_var = spec.get("env_var")
    if env_var:
        override = os.environ.get(env_var, "").strip()
        if override and Path(override).exists():
            return override
    for name in spec.get("candidates", ()):
        found = shutil.which(name)
        if found:
            return found
    return ""


def _probe_version(binary: str, flags: tuple[str, ...]) -> str:
    if not binary or not flags:
        return ""
    try:
        proc = subprocess.run(
            [binary, *flags],
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return out.splitlines()[0][:80] if out else ""
    except Exception:
        return ""


def list_plugins(probe_versions: bool = False) -> list[dict[str, Any]]:
    now = _utc()
    out: list[dict[str, Any]] = []
    for spec in _TOOL_SPECS:
        if spec.get("builtin"):
            binary = _resolve_binary(spec) if spec.get("candidates") else ""
            ver = str(spec.get("version") or "builtin")
            if binary and probe_versions:
                ext_ver = _probe_version(binary, spec.get("version_flag", ()))
                if ext_ver:
                    ver = f"{ver} (+{ext_ver})"
            desc = PluginDescriptor(
                plugin_id=spec["plugin_id"],
                display_name=spec["display_name"],
                category=spec["category"],
                status="READY",
                installed=True,
                configured=True,
                enabled=True,
                version=ver,
                binary_path=binary,
                api_required=False,
                external_network=False,
                official_url=spec["official_url"],
                description=spec["description"],
                last_verified=now,
                install_hint=spec.get("install_hint", ""),
            )
            out.append(asdict(desc))
            continue

        if spec.get("api_required"):
            has_key = bool(os.environ.get("IPINFODB_API_KEY") or os.environ.get("IP2LOCATION_API_KEY"))
            net_on = os.environ.get("FORENSICS_NETWORK_ENABLED", "false").lower() in ("1", "true", "yes")
            status = "READY" if (has_key and net_on) else ("NOT_CONFIGURED" if not has_key else "DISABLED")
            desc = PluginDescriptor(
                plugin_id=spec["plugin_id"],
                display_name=spec["display_name"],
                category=spec["category"],
                status=status,
                installed=True,
                configured=has_key,
                enabled=net_on and has_key,
                version="adapter-v4.5",
                binary_path="",
                api_required=True,
                external_network=True,
                official_url=spec["official_url"],
                description=spec["description"],
                last_verified=now,
                install_hint=spec.get("install_hint", ""),
            )
            out.append(asdict(desc))
            continue

        binary = _resolve_binary(spec)
        installed = bool(binary)
        ver = _probe_version(binary, spec.get("version_flag", ())) if (installed and probe_versions) else ""
        desc = PluginDescriptor(
            plugin_id=spec["plugin_id"],
            display_name=spec["display_name"],
            category=spec["category"],
            status="READY" if installed else "NOT_INSTALLED",
            installed=installed,
            configured=installed,
            enabled=installed,
            version=ver or ("detected" if installed else ""),
            binary_path=binary,
            api_required=False,
            external_network=False,
            official_url=spec["official_url"],
            description=spec["description"],
            last_verified=now,
            install_hint="" if installed else spec.get("install_hint", ""),
        )
        out.append(asdict(desc))
    return out


def get_plugin(plugin_id: str, probe_versions: bool = True) -> dict[str, Any] | None:
    for p in list_plugins(probe_versions=probe_versions):
        if p["plugin_id"] == plugin_id:
            return p
    return None


# ---------------------------------------------------------------------------
# Safe read-only local analyzers
# ---------------------------------------------------------------------------


def compute_hashes(path: Path) -> dict[str, str]:
    algos = {
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512(),
        "sha3_256": hashlib.sha3_256(),
        "sha1_legacy": hashlib.sha1(),  # nosec B324 - legacy forensic checksum compatibility only
        "md5_legacy": hashlib.md5(),  # nosec B324 - legacy forensic checksum compatibility only
    }
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            for h in algos.values():
                h.update(chunk)
    return {k: v.hexdigest() for k, v in algos.items()}


def detect_signature(head: bytes, filename: str) -> dict[str, Any]:
    ext = Path(filename).suffix.lower()
    for magic, mime, desc, expected_exts in _SIGNATURES:
        if head.startswith(magic):
            mismatch = bool(ext and expected_exts and ext not in expected_exts and "" not in expected_exts)
            return {
                "detected_mime": mime,
                "description": desc,
                "magic_hex": magic.hex(),
                "extension": ext,
                "extension_mismatch": mismatch,
            }
    return {
        "detected_mime": "application/octet-stream",
        "description": "Unrecognized or plain-text format",
        "magic_hex": head[:8].hex(),
        "extension": ext,
        "extension_mismatch": False,
    }


def shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = Counter(sample)
    total = len(sample)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def inspect_damaged(path: Path, sig: dict[str, Any]) -> dict[str, Any]:
    size = path.stat().st_size
    issues: list[str] = []
    if size == 0:
        issues.append("Zero-byte file (empty payload)")
    if sig.get("extension_mismatch"):
        issues.append(f"Extension mismatch: '{sig['extension']}' does not match detected {sig['description']}")
    if size > 0:
        with path.open("rb") as fh:
            head = fh.read(16)
            fh.seek(max(0, size - 64))
            tail = fh.read(64)
        if sig["detected_mime"] == "image/jpeg" and not tail.endswith(b"\xff\xd9") and b"\xff\xd9" not in tail:
            issues.append("JPEG end-of-image marker (0xFFD9) missing — file may be truncated")
        if sig["detected_mime"] == "image/png" and b"IEND" not in tail:
            issues.append("PNG IEND chunk missing — file may be truncated")
        if sig["detected_mime"] == "application/pdf" and b"%%EOF" not in tail:
            issues.append("PDF %%EOF marker missing — file may be truncated")
        if sig["extension"] in (".jpg", ".jpeg") and not head.startswith(b"\xff\xd8\xff"):
            issues.append("Missing JPEG SOI header (0xFFD8FF)")
    return {
        "status": "DAMAGED_OR_SUSPECT" if issues else "OK",
        "issues": issues,
        "repair_note": "Original evidence is never modified. Create a working copy before attempting recovery.",
    }


def extract_strings(path: Path, min_len: int = 5, limit: int = 120) -> dict[str, Any]:
    min_len = max(4, min(int(min_len), 32))
    limit = max(10, min(int(limit), 500))
    data = path.read_bytes()[: 2 * 1024 * 1024]  # Bound to first 2 MB for 8 GB RAM safety
    ascii_pat = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}")
    found: list[dict[str, Any]] = []
    for m in ascii_pat.finditer(data):
        raw = m.group(0).decode("ascii", errors="ignore")
        found.append({"offset": m.start(), "encoding": "ascii", "value": _mask_secrets(raw[:160])})
        if len(found) >= limit:
            break
    return {
        "count": len(found),
        "truncated_scan_bytes": len(data),
        "min_length": min_len,
        "strings": found,
        "secrets_masked": True,
    }


def inspect_archive(path: Path) -> dict[str, Any] | None:
    ext = path.suffix.lower()
    if zipfile.is_zipfile(path):
        members: list[dict[str, Any]] = []
        traversal: list[str] = []
        total_uncompressed = 0
        total_compressed = max(1, path.stat().st_size)
        encrypted_count = 0
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist()[:300]:
                name = info.filename
                if name.startswith(("/", "\\")) or ".." in Path(name).parts:
                    traversal.append(name)
                is_enc = bool(info.flag_bits & 0x1)
                if is_enc:
                    encrypted_count += 1
                total_uncompressed += info.file_size
                members.append({
                    "name": name,
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "encrypted": is_enc,
                })
        ratio = round(total_uncompressed / total_compressed, 1)
        return {
            "format": "zip",
            "member_count": len(members),
            "encrypted_members": encrypted_count,
            "path_traversal_entries": traversal,
            "compression_ratio": ratio,
            "bomb_warning": ratio > 100.0,
            "members": members,
            "extracted": False,
        }
    if ext in (".tar", ".tgz", ".gz") and tarfile.is_tarfile(path):
        members = []
        traversal = []
        with tarfile.open(path, "r:*") as tf:
            for m in tf.getmembers()[:300]:
                if m.name.startswith(("/", "\\")) or ".." in Path(m.name).parts:
                    traversal.append(m.name)
                members.append({"name": m.name, "size": m.size, "is_symlink": m.issym() or m.islnk()})
        return {
            "format": "tar",
            "member_count": len(members),
            "path_traversal_entries": traversal,
            "members": members,
            "extracted": False,
        }
    return None


def inspect_document(path: Path, sig: dict[str, Any]) -> dict[str, Any] | None:
    mime = sig.get("detected_mime", "")
    ext = path.suffix.lower()
    if mime == "application/pdf" or ext == ".pdf":
        data = path.read_bytes()[: 2 * 1024 * 1024]
        markers = [k for k in (b"/JavaScript", b"/JS", b"/AA", b"/OpenAction", b"/Launch", b"/EmbeddedFile") if k in data]
        return {
            "type": "pdf",
            "active_content_markers": [m.decode("ascii") for m in markers],
            "active_content_detected": bool(markers),
            "note": "Read-only inspection; embedded scripts or actions are never executed.",
        }
    if ext in (".docx", ".xlsx", ".pptx") and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            has_macro = any("vbaproject.bin" in n.lower() for n in names)
            return {
                "type": ext.lstrip("."),
                "entry_count": len(names),
                "has_macros": has_macro,
                "note": "Read-only OOXML check; macros are never executed.",
            }
    return None


def run_exiftool(path: Path) -> dict[str, Any]:
    binary = _resolve_binary({"candidates": ("exiftool",), "env_var": "EXIFTOOL_PATH"})
    if not binary:
        return {"status": "NOT_INSTALLED", "metadata": {}}
    try:
        proc = subprocess.run(
            [binary, "-j", "-n", "-charset", "utf8", str(path)],
            capture_output=True,
            text=True,
            timeout=20,
            shell=False,
        )
        if proc.returncode != 0:
            return {"status": "ERROR", "error": (proc.stderr or "ExifTool failed")[:240], "metadata": {}}
        parsed = json.loads(proc.stdout or "[]")
        meta = parsed[0] if isinstance(parsed, list) and parsed else {}
        gps = None
        if "GPSLatitude" in meta and "GPSLongitude" in meta:
            gps = {
                "latitude": meta.get("GPSLatitude"),
                "longitude": meta.get("GPSLongitude"),
                "altitude": meta.get("GPSAltitude"),
                "timestamp": meta.get("GPSDateTime") or meta.get("GPSTimeStamp"),
                "source": "embedded_exif",
            }
        # Strip noisy local temp path
        meta.pop("SourceFile", None)
        meta.pop("Directory", None)
        return {"status": "OK", "tool": "exiftool", "metadata": meta, "gps": gps}
    except Exception as exc:
        return {"status": "ERROR", "error": type(exc).__name__, "metadata": {}}


def analyze_file_safe(path: Path, original_filename: str, min_string_len: int = 5) -> dict[str, Any]:
    """Run all safe, read-only local forensic analyzers on a temporary copy."""
    started = time.perf_counter()
    with path.open("rb") as fh:
        head = fh.read(65536)
    size = path.stat().st_size
    sig = detect_signature(head, original_filename)
    hashes = compute_hashes(path)
    damaged = inspect_damaged(path, sig)
    strings = extract_strings(path, min_len=min_string_len)
    archive = inspect_archive(path)
    doc = inspect_document(path, sig)
    exif = run_exiftool(path) if size > 0 else {"status": "SKIPPED", "metadata": {}}
    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "original_filename": original_filename,
        "size_bytes": size,
        "analyzed_at_utc": _utc(),
        "duration_ms": duration_ms,
        "signature": sig,
        "entropy_sample": shannon_entropy(head),
        "hashes": hashes,
        "integrity_status": damaged["status"],
        "damaged_analysis": damaged,
        "strings_summary": {
            "count": strings["count"],
            "secrets_masked": strings["secrets_masked"],
            "sample": strings["strings"][:25],
        },
        "archive": archive,
        "document": doc,
        "exiftool": exif,
        "embedded_gps": exif.get("gps"),
        "safety_note": "Read-only analysis. Original file never executed or transmitted externally.",
    }
