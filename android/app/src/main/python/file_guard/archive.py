"""Bounded ZIP-family archive inspection without filesystem extraction.

Only archive metadata and member bytes are inspected. Members are decompressed
incrementally in memory under strict per-member, aggregate and compression-ratio
limits. No member is written to disk or executed.
"""
from __future__ import annotations

from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath, PureWindowsPath
import stat
import struct
import unicodedata
import zipfile
import zlib

from .agents import BuiltinSignatureMatcher

MAX_ARCHIVE_INSPECTION_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 256
# zipfile materialises every central-directory record before any limit here applies. A record is at least 46 bytes,
# so a small upload can hold hundreds of thousands of them; count them cheaply and refuse before opening the archive.
MAX_ARCHIVE_DIRECTORY_RECORDS = 20_000
MAX_ARCHIVE_MEMBER_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_COMPRESSION_RATIO = 100
_READ_CHUNK_BYTES = 64 * 1024
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_EXECUTABLE_SUFFIXES = {
    ".apk", ".bat", ".cmd", ".com", ".dll", ".exe", ".hta", ".jar",
    ".js", ".jse", ".msi", ".ps1", ".scr", ".sh", ".vbe", ".vbs",
}


def archive_inspection_limit() -> dict:
    signal = {
        "code": "ARCHIVE_INSPECTION_SIZE_LIMIT",
        "severity": "medium",
        "detail": "Archive exceeds the bounded in-memory inspection limit; member inspection is incomplete.",
    }
    return {
        "agent": "archive_inspection",
        "status": "limit_exceeded",
        "entries_seen": 0,
        "entries_inspected": 0,
        "bytes_inspected": 0,
        "findings": [],
        "signals": [signal],
    }


def _central_directory_record_count(data: bytes, limit: int) -> int:
    """Count central-directory records by walking their length fields (no members parsed); stops once past `limit`."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0 or eocd + 22 > len(data):
        return 0
    size = int.from_bytes(data[eocd + 12:eocd + 16], "little")
    offset = int.from_bytes(data[eocd + 16:eocd + 20], "little")
    if size == 0xFFFFFFFF or offset == 0xFFFFFFFF:  # ZIP64: the real values are elsewhere, so bound by the whole file
        return len(data) // 46
    # zipfile locates the directory as (end record position - directory size), so prepended data cannot hide it.
    pos, end, count = max(0, eocd - size), eocd, 0
    while pos + 46 <= end and data[pos:pos + 4] == b"PK\x01\x02":
        count += 1
        if count > limit:
            break
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, pos + 28)
        pos += 46 + name_len + extra_len + comment_len
    return count


def _member_detected_type(prefix: bytes) -> str:
    if prefix.startswith(b"%PDF-"):
        return "PDF"
    if prefix.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "OLE document"
    if prefix.startswith(b"dex\n"):
        return "Android DEX"
    return "Unknown / unrecognized"


def inspect_zip_archive(data: bytes) -> dict:
    """Inspect a ZIP/APK/Office/JAR container with bounded, non-extracting reads."""
    if not isinstance(data, bytes):
        raise TypeError("Archive data must be bytes.")
    if not data.startswith(_ZIP_SIGNATURES):
        return {
            "agent": "archive_inspection", "status": "not_applicable",
            "entries_seen": 0, "entries_inspected": 0, "bytes_inspected": 0,
            "findings": [], "signals": [],
        }
    if len(data) > MAX_ARCHIVE_INSPECTION_BYTES:
        return archive_inspection_limit()
    if _central_directory_record_count(data, MAX_ARCHIVE_DIRECTORY_RECORDS) > MAX_ARCHIVE_DIRECTORY_RECORDS:
        limited = archive_inspection_limit()
        limited["signals"] = [{
            "code": "ARCHIVE_ENTRY_COUNT_LIMIT", "severity": "medium",
            "detail": "Archive declares an unreasonable number of entries; member inspection was skipped.",
        }]
        return limited

    findings: list[dict] = []
    signals: list[dict] = []
    entries_inspected = 0
    bytes_inspected = 0
    member_summaries: list[dict] = []
    partial = False

    def flag(rule_id: str, severity: str, detail: str, member: str | None = None) -> None:
        finding = {"rule_id": rule_id, "detail": detail}
        if member:
            finding["member"] = member[:256]
        findings.append(finding)
        signals.append({
            "code": rule_id,
            "severity": severity,
            "detail": detail if not member else f"{member[:128]}: {detail}",
        })

    try:
        with zipfile.ZipFile(BytesIO(data), "r") as archive:
            infos = archive.infolist()
            entries_seen = len(infos)
            if entries_seen > MAX_ARCHIVE_ENTRIES:
                flag("ARCHIVE_ENTRY_COUNT_LIMIT", "medium",
                     f"Archive contains {entries_seen} entries; only the first {MAX_ARCHIVE_ENTRIES} are inspected.")
                infos = infos[:MAX_ARCHIVE_ENTRIES]
                partial = True

            # Treat Unicode-equivalent and case-only names as collisions too.
            # This catches archives whose member names alias on common filesystems,
            # even though SATARK never extracts archive contents.
            seen_names: set[str] = set()
            for info in infos:
                original_name = info.filename
                normalized_name = original_name.replace("\\", "/")
                posix_path = PurePosixPath(normalized_name)
                windows_path = PureWindowsPath(original_name)
                if (normalized_name.startswith("/") or windows_path.is_absolute()
                        or bool(windows_path.drive) or ".." in posix_path.parts
                        or "\x00" in original_name):
                    flag("ARCHIVE_PATH_TRAVERSAL", "high",
                         "Member name contains an absolute path, drive prefix, parent traversal or NUL byte.",
                         original_name)
                    partial = True

                collision_key = unicodedata.normalize("NFC", normalized_name).casefold()
                if collision_key in seen_names:
                    flag("ARCHIVE_DUPLICATE_MEMBER", "medium",
                         "Archive contains member paths that collide after Unicode normalization and case folding.",
                         original_name)
                    partial = True
                seen_names.add(collision_key)

                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    flag("ARCHIVE_SYMLINK_MEMBER", "medium",
                         "Archive member is a symbolic link and is not followed.",
                         original_name)
                    partial = True
                    continue
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    flag("ARCHIVE_ENCRYPTED_MEMBER", "low",
                         "Encrypted member cannot be inspected without a password.",
                         original_name)
                    partial = True
                    continue
                if info.file_size < 0 or info.compress_size < 0:
                    flag("ARCHIVE_INVALID_SIZE", "medium",
                         "Archive member declares a negative size.", original_name)
                    partial = True
                    continue
                if info.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                    flag("ARCHIVE_MEMBER_SIZE_LIMIT", "medium",
                         f"Member declares {info.file_size} bytes; limit is {MAX_ARCHIVE_MEMBER_BYTES}.",
                         original_name)
                    partial = True
                    continue
                if bytes_inspected + info.file_size > MAX_ARCHIVE_TOTAL_BYTES:
                    flag("ARCHIVE_TOTAL_SIZE_LIMIT", "medium",
                         "Aggregate declared uncompressed size exceeds the archive inspection limit.",
                         original_name)
                    partial = True
                    break
                ratio = info.file_size / max(info.compress_size, 1)
                if info.file_size and (info.compress_size == 0 or ratio > MAX_ARCHIVE_COMPRESSION_RATIO):
                    flag("ARCHIVE_HIGH_COMPRESSION_RATIO", "high",
                         f"Member compression ratio exceeds the configured {MAX_ARCHIVE_COMPRESSION_RATIO}:1 limit.",
                         original_name)
                    partial = True
                    continue
                if PurePosixPath(normalized_name).suffix.lower() in _EXECUTABLE_SUFFIXES:
                    flag("ARCHIVE_EXECUTABLE_MEMBER", "medium",
                         "Archive contains an executable or script member; it was not executed.",
                         original_name)

                digest = sha256()
                prefix = bytearray()
                matcher_prefix = bytearray()
                matcher = None
                member_bytes = 0
                complete = True
                try:
                    with archive.open(info, "r") as member:
                        while True:
                            remaining_member = MAX_ARCHIVE_MEMBER_BYTES - member_bytes + 1
                            remaining_total = MAX_ARCHIVE_TOTAL_BYTES - bytes_inspected + 1
                            read_size = min(_READ_CHUNK_BYTES, remaining_member, remaining_total)
                            if read_size <= 0:
                                complete = False
                                break
                            chunk = member.read(read_size)
                            if not chunk:
                                break
                            member_bytes += len(chunk)
                            bytes_inspected += len(chunk)
                            if member_bytes > MAX_ARCHIVE_MEMBER_BYTES:
                                flag("ARCHIVE_MEMBER_SIZE_LIMIT", "medium",
                                     "Decompressed member exceeded its actual byte limit.", original_name)
                                complete = False
                                break
                            if bytes_inspected > MAX_ARCHIVE_TOTAL_BYTES:
                                flag("ARCHIVE_TOTAL_SIZE_LIMIT", "medium",
                                     "Decompressed archive exceeded its aggregate byte limit.", original_name)
                                complete = False
                                break
                            digest.update(chunk)
                            if len(prefix) < 4:
                                prefix.extend(chunk[:4 - len(prefix)])
                            if matcher is None:
                                take = min(len(chunk), 12 - len(matcher_prefix))
                                matcher_prefix.extend(chunk[:take])
                                if len(matcher_prefix) >= 12:
                                    matcher = BuiltinSignatureMatcher(
                                        original_name, _member_detected_type(bytes(matcher_prefix))
                                    )
                                    matcher.update(matcher_prefix)
                                    if take < len(chunk):
                                        matcher.update(chunk[take:])
                            else:
                                matcher.update(chunk)
                except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, NotImplementedError, zlib.error):
                    flag("ARCHIVE_MEMBER_READ_FAILED", "medium",
                         "Member could not be decompressed and verified safely.", original_name)
                    partial = True
                    continue

                if not complete:
                    partial = True
                    continue
                if member_bytes != info.file_size:
                    flag("ARCHIVE_MEMBER_SIZE_MISMATCH", "medium",
                         "Actual decompressed size differs from the central-directory declaration.",
                         original_name)
                    partial = True
                    continue

                entries_inspected += 1
                if matcher is None:
                    matcher = BuiltinSignatureMatcher(
                        original_name, _member_detected_type(bytes(matcher_prefix))
                    )
                    matcher.update(matcher_prefix)
                member_matches = matcher.result()["matches"]
                for match in member_matches:
                    detail = f"Archive member contains a static indicator: {match['description']}"
                    findings.append({
                        "rule_id": match["rule_id"],
                        "member": normalized_name[:256],
                        "detail": detail,
                    })
                    signals.append({
                        "code": "BUILTIN_PATTERN_MATCH",
                        "severity": "high",
                        "detail": f"{normalized_name[:128]}: {match['description']}",
                        "rule_id": match["rule_id"],
                    })
                nested = bytes(prefix).startswith(_ZIP_SIGNATURES)
                if nested:
                    flag("ARCHIVE_NESTED_CONTAINER", "info",
                         "Nested archive detected; recursion is intentionally disabled.",
                         original_name)
                    partial = True
                member_summaries.append({
                    "name": normalized_name[:256],
                    "size_bytes": member_bytes,
                    "sha256": digest.hexdigest(),
                    "nested_archive": nested,
                    "matches": [item["rule_id"] for item in member_matches],
                })
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        flag("ARCHIVE_PARSE_FAILED", "medium",
             "ZIP central directory or archive structure is malformed or incomplete.")
        return {
            "agent": "archive_inspection", "status": "invalid",
            "entries_seen": 0, "entries_inspected": entries_inspected,
            "bytes_inspected": bytes_inspected, "findings": findings,
            "signals": signals, "members": member_summaries,
        }

    return {
        "agent": "archive_inspection",
        "status": "partial" if partial else "checked",
        "entries_seen": entries_seen,
        "entries_inspected": entries_inspected,
        "bytes_inspected": bytes_inspected,
        "findings": findings,
        "signals": signals,
        "members": member_summaries,
    }
