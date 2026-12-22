#!/usr/bin/env python3
"""SATARK native Linux telemetry collector (stdlib-only, no network access).

Collects selected security-relevant lines from an operator-specified auth log
and records bounded file-integrity observations. This is a lightweight sensor,
not a replacement for kernel audit/eBPF/EDR telemetry. Run with least privilege.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_FILES = 5000
MAX_STATE_BYTES = 8 * 1024 * 1024
AUTH_PATTERNS = (
    ("auth_failed", re.compile(r"failed password|authentication failure|invalid user|failed publickey", re.I)),
    ("auth_success", re.compile(r"accepted password|accepted publickey|successful login", re.I)),
    ("privilege_use", re.compile(r"sudo:|COMMAND=|\bsu(?:\[\d+\])?: |session opened for user root", re.I)),
    ("session_change", re.compile(r"session opened|session closed", re.I)),
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_auth_line(line: str) -> str | None:
    for event_type, pattern in AUTH_PATTERNS:
        if pattern.search(line):
            return event_type
    return None


EVENT_ID_DOMAIN = b"satark.native-event.v2"


def boot_id() -> str:
    """Kernel boot identity; scopes PID/socket identities that restart with the host."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()[:64] or "unknown-boot"
    except OSError:
        return "unknown-boot"


def stable_event_id(source: str, cursor: str, raw_sha256: str) -> str:
    """Domain-separated identity: source, source-specific cursor and record digest.

    The authenticated sensor ID is bound server-side by the (sensor_id, event_id)
    registry key, so equal IDs from two endpoints are distinct events.
    """
    material = b"\0".join((EVENT_ID_DOMAIN, source.encode(), cursor.encode(), raw_sha256.encode()))
    return sha256(material)


_MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}
_SYSLOG_TS = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?![\d:])")
_ISO_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?(?![\d:])")
LOG_TIME_MAX_AGE = 29 * 86400  # inside the server's 30-day ingestion window
LOG_TIME_MAX_FUTURE = 120


def parse_log_timestamp(line: str, now: float | None = None) -> int | None:
    """Return the Unix time written at the start of a syslog/ISO-8601 log line.

    RFC 3164 timestamps carry neither a year nor a zone, so the sensor's local
    zone and the nearest year not in the future are assumed. Values outside the
    server's ingestion window are rejected (None) and the caller falls back to
    the collector clock rather than producing a batch the API would refuse.
    """
    from datetime import datetime, timedelta, timezone

    now = time.time() if now is None else now
    value: float | None = None
    try:
        match = _SYSLOG_TS.match(line)
        if match and match.group(1) in _MONTHS:
            month, day = _MONTHS[match.group(1)], int(match.group(2))
            hour, minute, second = (int(match.group(i)) for i in (3, 4, 5))
            year = datetime.fromtimestamp(now).year
            value = datetime(year, month, day, hour, minute, second).timestamp()
            if value > now + 86400:
                value = datetime(year - 1, month, day, hour, minute, second).timestamp()
        else:
            match = _ISO_TS.match(line)
            if match:
                year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
                zone = match.group(7)
                if zone is None:
                    value = datetime(year, month, day, hour, minute, second).timestamp()
                else:
                    offset = timedelta(0) if zone == "Z" else timedelta(
                        hours=int(zone[1:3]), minutes=int(zone[-2:])) * (1 if zone[0] == "+" else -1)
                    value = datetime(year, month, day, hour, minute, second, tzinfo=timezone(offset)).timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    if value is None or value < now - LOG_TIME_MAX_AGE or value > now + LOG_TIME_MAX_FUTURE:
        return None
    return int(value)


_LOG_TIMED = {"auth_failed", "auth_success", "privilege_use", "session_change"}


def event_record(source: str, event_type: str, raw: bytes, observed_at: int | None = None, cursor: str = "") -> dict[str, Any]:
    excerpt = raw[:4096].decode("utf-8", "replace").strip()
    details: dict[str, Any] = {}
    if observed_at is None and event_type in _LOG_TIMED:
        logged = parse_log_timestamp(excerpt)
        details["time_source"] = "log_line" if logged is not None else "collector_clock"
        observed_at = logged
    source_ip = (
        re.search(r"\bfrom\s+((?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f:]{3,39})\b", excerpt, re.I)
        or re.search(r"\brhost=((?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f:]{3,39})(?=\s|$)", excerpt, re.I)
    )
    account = (
        re.search(r"(?:Failed password|Accepted [^ ]+) for (?:invalid user )?([^ ]+)", excerpt, re.I)
        or re.search(r"Invalid user ([^ ]+)", excerpt, re.I)
        or re.search(r"sudo:\s*([^ :]+)", excerpt, re.I)
        or re.search(r"authentication failure;.*?\buser=([^ ]+)", excerpt, re.I)
    )
    if source_ip:
        details["source_ip"] = source_ip.group(1)[:64]
    if account:
        details["account"] = account.group(1)[:128]
    return {
        "schema": "satark.native-event.v1",
        "event_id": stable_event_id(source, cursor, sha256(raw)),
        "observed_at_unix": int(time.time()) if observed_at is None else int(observed_at),
        "source": source,
        "provider": "firstlight-native-sensor",
        "event_type": event_type,
        "severity": {"auth_failed": "medium", "auth_success": "low", "privilege_use": "medium", "session_change": "low"}.get(event_type, "info"),
        "raw_sha256": sha256(raw),
        "raw_excerpt": excerpt,
        "details": details,
        "collector": "satark-native-linux",
        "evidence_class": "observed_local_source",
    }


def _open_regular_nofollow(path: Path, *, flags: int = os.O_RDONLY) -> int:
    """Open a regular file without following symlinks, then verify the opened inode."""
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("path must resolve to a regular non-symlink file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def parse_auth_log(path: Path, max_bytes: int = MAX_LOG_BYTES) -> list[dict[str, Any]]:
    """Read only a bounded tail; refuse symlinks and special files even across races."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    try:
        fd = _open_regular_nofollow(path)
        with os.fdopen(fd, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            handle.seek(max(0, size - max_bytes))
            data = handle.read(max_bytes)
    except OSError as exc:
        raise ValueError(f"cannot safely read auth log: {exc.__class__.__name__}") from exc
    rows = []
    base = max(0, size - max_bytes)
    position = 0
    for full_line in data.splitlines(keepends=True):
        raw_line = full_line.rstrip(b"\r\n")[:MAX_LINE_BYTES]
        event_type = classify_auth_line(raw_line.decode("utf-8", "replace"))
        if event_type:
            rows.append(event_record(str(path), event_type, raw_line, cursor=f"tail:{base + position}"))
        position += len(full_line)
    return rows


def parse_auth_log_incremental(
    path: Path, state_path: Path, max_bytes: int = MAX_LOG_BYTES,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Incremental read plus a fingerprint of the already-consumed head of the file."""
    rows, state = _parse_auth_log_incremental(path, state_path, max_bytes)
    try:
        fd = _open_regular_nofollow(path)
        with os.fdopen(fd, "rb") as handle:
            length = min(int(state["offset"]), 256)
            state["head"] = sha256(handle.read(length)) if length else ""
    except OSError:
        state["head"] = ""
    return rows, state


def _parse_auth_log_incremental(
    path: Path, state_path: Path, max_bytes: int = MAX_LOG_BYTES,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read only newly appended complete auth-log lines with rotation detection.

    If the cursor falls more than max_bytes behind, the skipped range is made
    explicit as a sensor_health event instead of silently pretending coverage.
    """
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    try:
        fd = _open_regular_nofollow(path)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            state = load_json(state_path)
            same_file = state.get("device") == info.st_dev and state.get("inode") == info.st_ino
            offset = int(state.get("offset", 0)) if same_file else 0
            generation = int(state.get("generation", 0))
            if state and not same_file:
                generation += 1  # rotation: a new file identity begins a new generation
            head_len = min(offset, 256)
            handle.seek(0)
            head = sha256(handle.read(head_len)) if head_len else ""
            if offset < 0 or offset > info.st_size or (same_file and head_len and state.get("head") != head):
                offset = 0
                generation += 1  # truncation/rewrite (copytruncate): same inode, restarted offsets
            skipped = max(0, info.st_size - offset - max_bytes)
            start = offset + skipped
            handle.seek(start)
            data = handle.read(max_bytes)
    except OSError as exc:
        raise ValueError(f"cannot safely read auth log: {exc.__class__.__name__}") from exc
    skipped_total = skipped
    if skipped:
        first_newline = data.find(b"\n")
        if first_newline < 0:
            skipped_total += len(data)
            notice = f"auth log cursor exceeded bounded backlog; {skipped_total} bytes skipped".encode()
            event = event_record(str(path), "sensor_health", notice, cursor=f"{info.st_dev}:{info.st_ino}:{generation}:gap:{start}")
            event["severity"] = "medium"
            event["details"] = {"collector": "auth-log", "skipped_bytes": skipped_total, "coverage_gap": True}
            return [event], {"device": info.st_dev, "inode": info.st_ino, "offset": start + len(data), "generation": generation}
        skipped_total += first_newline + 1
        start += first_newline + 1
        data = data[first_newline + 1:]
    last_newline = data.rfind(b"\n")
    if last_newline < 0:
        if skipped_total:
            notice = f"auth log cursor exceeded bounded backlog; {skipped_total} bytes skipped".encode()
            event = event_record(str(path), "sensor_health", notice, cursor=f"{info.st_dev}:{info.st_ino}:{generation}:gap:{start}")
            event["severity"] = "medium"
            event["details"] = {"collector": "auth-log", "skipped_bytes": skipped_total, "coverage_gap": True}
            return [event], {"device": info.st_dev, "inode": info.st_ino, "offset": start, "generation": generation}
        return [], {"device": info.st_dev, "inode": info.st_ino, "offset": start, "generation": generation}
    complete = data[:last_newline + 1]
    rows: list[dict[str, Any]] = []
    if skipped_total:
        notice = f"auth log cursor exceeded bounded backlog; {skipped_total} bytes skipped".encode()
        event = event_record(str(path), "sensor_health", notice, cursor=f"{info.st_dev}:{info.st_ino}:{generation}:gap:{start}")
        event["severity"] = "medium"
        event["details"] = {"collector": "auth-log", "skipped_bytes": skipped_total, "coverage_gap": True}
        rows.append(event)
    position = 0
    for full_line in complete.splitlines(keepends=True):
        raw_line = full_line.rstrip(b"\r\n")[:MAX_LINE_BYTES]
        event_type = classify_auth_line(raw_line.decode("utf-8", "replace"))
        if event_type:
            cursor = f"{info.st_dev}:{info.st_ino}:{generation}:{start + position}"
            rows.append(event_record(str(path), event_type, raw_line, cursor=cursor))
        position += len(full_line)
    return rows, {
        "device": info.st_dev, "inode": info.st_ino, "offset": start + len(complete),
        "generation": generation,
    }


PERSISTENCE_FILES = (
    "/etc/crontab", "/etc/rc.local", "/etc/ld.so.preload", "/etc/profile", "/etc/environment",
    "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys", "/root/.bashrc",
)
PERSISTENCE_DIRECTORIES = (
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly",
    "/etc/systemd/system", "/etc/sudoers.d", "/etc/profile.d", "/etc/ssh/sshd_config.d",
    "/var/spool/cron/crontabs", "/etc/init.d",
)


def persistence_kind(path: str) -> str | None:
    """Classify a path that grants code execution or access on later boots or logins."""
    if path.endswith("/authorized_keys") or path.endswith("/authorized_keys2"):
        return "ssh_authorized_keys"
    if path == "/etc/ld.so.preload":
        return "dynamic_loader_preload"
    if path.startswith("/etc/sudoers"):
        return "privilege_policy"
    if "/cron" in path or path == "/etc/crontab":
        return "scheduled_task"
    if path.startswith(("/etc/systemd/", "/etc/init.d/")) or path == "/etc/rc.local":
        return "service_definition"
    if path.startswith(("/etc/profile", "/etc/environment")) or path.endswith(("/.bashrc", "/.profile", "/.bash_profile")):
        return "shell_startup"
    return None


def default_watch_paths(root: Path = Path("/"), home_root: Path | None = None) -> list[Path]:
    """Existing persistence and access-control locations to watch by default.

    Missing locations are skipped (a scan of a missing root would mark every cycle
    incomplete and permanently suppress deletion events).
    """
    candidates = [root / "etc/ssh", *(root / item.lstrip("/") for item in PERSISTENCE_FILES + PERSISTENCE_DIRECTORIES)]
    homes = home_root if home_root is not None else root / "home"
    try:
        for home in sorted(homes.iterdir())[:256]:
            for name in (".ssh/authorized_keys", ".bashrc", ".profile"):
                candidates.append(home / name)
    except OSError:
        pass
    seen: set[str] = set()
    result: list[Path] = []
    for path in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        try:
            info = path.lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) or (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)):
            result.append(path)
    return result


def scan_files(paths: list[Path], max_files: int = MAX_FILES) -> dict[str, dict[str, Any]]:
    """Build a bounded manifest of regular files, without following symlinks.

    The completeness marker prevents permission errors, transient mounts or a
    file-count cap from being misreported as mass file deletion.
    """
    manifest: dict[str, dict[str, Any]] = {}
    complete = True
    for root in paths:
        if len(manifest) >= max_files:
            complete = False
            break
        try:
            root_info = root.lstat()
        except OSError:
            complete = False
            continue
        if stat.S_ISREG(root_info.st_mode):
            candidates = (root,)
        elif stat.S_ISDIR(root_info.st_mode) and not stat.S_ISLNK(root_info.st_mode):
            candidates = root.rglob("*")
        else:
            complete = False
            continue
        try:
            for path in candidates:
                if len(manifest) >= max_files:
                    complete = False
                    break
                try:
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        complete = False
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    if info.st_size > MAX_FILE_BYTES:
                        complete = False
                        continue
                    fd = _open_regular_nofollow(path)
                    with os.fdopen(fd, "rb") as handle:
                        opened_info = os.fstat(handle.fileno())
                        if opened_info.st_size > MAX_FILE_BYTES:
                            complete = False
                            continue
                        content = handle.read(MAX_FILE_BYTES + 1)
                    if len(content) > MAX_FILE_BYTES:
                        complete = False
                        continue
                    manifest[str(path)] = {
                        "size": len(content),
                        "mtime_ns": info.st_mtime_ns,
                        "sha256": sha256(content),
                    }
                except OSError:
                    complete = False
                    continue
        except OSError:
            complete = False
    manifest["_scan_complete"] = {"complete": complete}
    return manifest

def advance_file_observation(previous: dict[str, Any], current: dict[str, Any]) -> tuple[str, int]:
    """Persist an observation epoch and monotonic generation with the FIM manifest.

    The epoch changes if the local state file is lost or replaced. A generation
    identifies one collection cycle and remains stable if journal append succeeds
    but the state write must be retried.
    """
    epoch = previous.get("_observation_epoch")
    if not isinstance(epoch, str) or not re.fullmatch(r"[0-9a-f]{32}", epoch):
        epoch = secrets.token_hex(16)
    generation = previous.get("_observation_generation", 0)
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
        raise ValueError("file-integrity observation generation is invalid")
    generation += 1
    current["_observation_epoch"] = epoch
    current["_observation_generation"] = generation
    return epoch, generation


def integrity_events(previous: dict[str, Any], current: dict[str, Any], observed_at: int | None = None) -> list[dict[str, Any]]:
    previous_complete = isinstance(previous.get("_scan_complete"), dict) and previous["_scan_complete"].get("complete") is True
    current_complete = isinstance(current.get("_scan_complete"), dict) and current["_scan_complete"].get("complete") is True
    metadata = {"_scan_complete", "_observation_epoch", "_observation_generation"}
    previous_records = {key: value for key, value in previous.items() if key not in metadata}
    current_records = {key: value for key, value in current.items() if key not in metadata}
    epoch = current.get("_observation_epoch")
    generation = current.get("_observation_generation")
    if not isinstance(epoch, str) or not re.fullmatch(r"[0-9a-f]{32}", epoch):
        raise ValueError("file-integrity observation epoch is missing or invalid")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise ValueError("file-integrity observation generation is missing or invalid")
    observation_cursor = f"fim:{epoch}:{generation}"
    events = []
    for path in sorted(current_records):
        old, new = previous_records.get(path), current_records[path]
        if old is None:
            event_type = "file_added"
        elif old.get("sha256") != new.get("sha256"):
            event_type = "file_modified"
        else:
            continue
        raw = json.dumps({"path": path, "old": old, "new": new}, sort_keys=True, separators=(",", ":")).encode()
        record = event_record("file_integrity:" + path, event_type, raw, observed_at, cursor=observation_cursor)
        record["severity"] = "medium" if event_type == "file_modified" else "low"
        kind = persistence_kind(path)
        if kind:
            record["persistence_kind"] = kind
            record["severity"] = "high"
        record["path"] = path
        record["previous_sha256"] = old.get("sha256") if old else None
        record["current_sha256"] = new["sha256"]
        events.append(record)
    if previous_complete and current_complete:
        for path in sorted(set(previous_records) - set(current_records)):
            raw = json.dumps({"path": path, "old": previous_records[path], "new": None}, sort_keys=True).encode()
            record = event_record("file_integrity:" + path, "file_missing", raw, observed_at, cursor=observation_cursor)
            record["severity"] = "medium"
            kind = persistence_kind(path)
            if kind:
                record["persistence_kind"] = kind
                record["severity"] = "high"
            record["path"] = path
            record["previous_sha256"] = previous_records[path].get("sha256")
            record["current_sha256"] = None
            events.append(record)
    return events

def _decode_proc_address(value: str, ipv6: bool) -> tuple[str, int]:
    address_hex, port_hex = value.split(":", 1)
    raw = bytes.fromhex(address_hex)
    if ipv6:
        if len(raw) != 16:
            raise ValueError("invalid IPv6 proc address")
        raw = b"".join(raw[index:index + 4][::-1] for index in range(0, 16, 4))
        family = socket.AF_INET6
    else:
        if len(raw) != 4:
            raise ValueError("invalid IPv4 proc address")
        raw = raw[::-1]
        family = socket.AF_INET
    return socket.inet_ntop(family, raw), int(port_hex, 16)


MAX_FD_LINKS = 200_000


def socket_owners(proc_root: Path, inodes: set[int], max_links: int = MAX_FD_LINKS) -> dict[int, int]:
    """Map socket inodes to the PID holding them, from /proc/<pid>/fd links ("socket:[inode]").

    Read-only and bounded. Processes the collector may not inspect (other users without privilege) are skipped, so a
    connection can stay unattributed; it is never assigned to a guessed process."""
    owners: dict[int, int] = {}
    if not inodes:
        return owners
    budget = max_links
    try:
        entries = sorted((entry for entry in os.listdir(proc_root) if entry.isdecimal()), key=int)
    except OSError:
        return owners
    for entry in entries:
        fd_dir = proc_root / entry / "fd"
        try:
            names = os.listdir(fd_dir)
        except OSError:
            continue
        for name in names:
            budget -= 1
            if budget < 0:
                return owners
            try:
                target = os.readlink(fd_dir / name)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                try:
                    inode = int(target[8:-1])
                except ValueError:
                    continue
                if inode in inodes and inode not in owners:
                    owners[inode] = int(entry)
        if len(owners) == len(inodes):
            break
    return owners


def _process_identity(proc_root: Path, pid: int) -> dict[str, Any]:
    base = proc_root / str(pid)
    identity: dict[str, Any] = {"pid": pid}
    try:
        identity["process"] = _read_proc_text(base / "comm").strip()[:256]
    except OSError:
        pass
    try:
        identity["executable"] = os.readlink(base / "exe")[:1024]
    except OSError:
        pass
    try:
        head, _, tail = _read_proc_text(base / "stat").rpartition(")")
        identity["start_ticks"] = int(tail.split()[19])
    except (OSError, ValueError, IndexError):
        pass
    return identity


def scan_network_connections(proc_root: Path = Path("/proc"), max_connections: int = 8192) -> dict[str, dict[str, Any]]:
    """Read a bounded snapshot of active outbound Linux TCP/UDP sockets."""
    if not 1 <= max_connections <= 32768:
        raise ValueError("max_connections must be between 1 and 32768")
    snapshot: dict[str, dict[str, Any]] = {}
    complete = True
    tables = (("tcp", False, "tcp"), ("tcp6", True, "tcp"),
              ("udp", False, "udp"), ("udp6", True, "udp"))
    for filename, ipv6, protocol in tables:
        path = proc_root / "net" / filename
        try:
            fd = _open_regular_nofollow(path)
            with os.fdopen(fd, "rb") as handle:
                raw = handle.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                complete = False
                raw = raw[:2 * 1024 * 1024]
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            complete = False
            continue
        lines = raw.decode("ascii", "replace").splitlines()[1:]
        for line in lines:
            if len(snapshot) >= max_connections:
                complete = False
                break
            fields = line.split()
            if len(fields) < 10:
                complete = False
                continue
            try:
                local_ip, local_port = _decode_proc_address(fields[1], ipv6)
                remote_ip, remote_port = _decode_proc_address(fields[2], ipv6)
                state_code = fields[3].upper()
                uid = int(fields[7])
                inode = int(fields[9])
                if remote_port == 0 or ipaddress.ip_address(remote_ip).is_unspecified:
                    continue
                if protocol == "tcp" and state_code not in {"01", "02"}:
                    continue
                identity = f"{protocol}:{inode}"
                snapshot[identity] = {
                    "protocol": protocol, "local_ip": local_ip, "local_port": local_port,
                    "remote_ip": remote_ip, "remote_port": remote_port,
                    "state": {"01": "ESTABLISHED", "02": "SYN_SENT"}.get(state_code, state_code),
                    "uid": uid, "inode": inode,
                }
            except (ValueError, IndexError, OSError):
                complete = False
                continue
    owners = socket_owners(proc_root, {record["inode"] for record in snapshot.values()})
    for record in snapshot.values():
        pid = owners.get(record["inode"])
        if pid is not None:
            record["owner"] = _process_identity(proc_root, pid)
    snapshot["_scan_complete"] = {"complete": complete}
    return snapshot


def network_connection_events(previous: dict[str, Any], current: dict[str, Any],
                              observed_at: int | None = None) -> list[dict[str, Any]]:
    """Emit new outbound connection observations; this is not packet inspection."""
    previous_records = {key: value for key, value in previous.items() if key not in {"_scan_complete", "_observation_epoch", "_observation_generation"}}
    current_records = {key: value for key, value in current.items() if key != "_scan_complete"}
    events: list[dict[str, Any]] = []
    for identity in sorted(set(current_records) - set(previous_records)):
        item = current_records[identity]
        raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode()
        event = event_record("network:" + identity, "network_connection", raw, observed_at, cursor=boot_id())
        event["details"] = {
            "protocol": item["protocol"], "local_ip": item["local_ip"],
            "local_port": item["local_port"], "remote_ip": item["remote_ip"],
            "remote_port": item["remote_port"], "state": item["state"], "uid": item["uid"],
        }
        owner = item.get("owner")
        if isinstance(owner, dict):  # the process holding the socket, when the collector could see it
            event["details"].update({key: owner[key] for key in ("pid", "process", "executable", "start_ticks") if key in owner})
        event["severity"] = "info"
        events.append(event)
    return events


def _read_proc_text(path: Path, limit: int = 8192) -> str:
    """Read a small /proc pseudo-file without following symlinks; raises OSError on failure."""
    fd = _open_regular_nofollow(path)
    with os.fdopen(fd, "rb") as handle:
        return handle.read(limit).decode("utf-8", "replace")


MAX_CMDLINE_CHARS = 512
MAX_LINEAGE_DEPTH = 6
_SECRET_FLAG = re.compile(r"^-{1,2}(?:pass(?:word|wd)?|secret|token|api[-_]?key|auth|credential|key)s?$", re.I)
_SECRET_ASSIGN = re.compile(r"^(-{0,2}[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[-_]?key|credential)[A-Za-z0-9_.-]*)=.*$", re.I)
_URL_CREDENTIALS = re.compile(r"(\w+://[^/\s:@]+):[^@\s/]+@")


def redact_cmdline(raw: bytes) -> str:
    """Return a bounded command line with credential-looking arguments removed.

    Command lines routinely carry passwords and tokens, so values following secret
    flags, ``name=value`` assignments with secret-like names and URL credentials are
    replaced before the text leaves the host. The result is length-bounded.
    """
    parts = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    cleaned: list[str] = []
    hide_next = False
    for part in parts:
        if hide_next:
            cleaned.append("[REDACTED]")
            hide_next = False
            continue
        if _SECRET_FLAG.match(part):
            cleaned.append(part)
            hide_next = True
            continue
        match = _SECRET_ASSIGN.match(part)
        if match:
            cleaned.append(match.group(1) + "=[REDACTED]")
            continue
        cleaned.append(_URL_CREDENTIALS.sub(r"\1:[REDACTED]@", part))
    text = " ".join(cleaned)
    return text[:MAX_CMDLINE_CHARS]


def _read_cmdline(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        with os.fdopen(fd, "rb") as handle:
            return redact_cmdline(handle.read(4096))
    except OSError:
        return ""


def process_lineage(snapshot: dict[str, dict[str, Any]], record: dict[str, Any]) -> list[str]:
    """Ancestor process names, nearest parent first, bounded and cycle-safe."""
    by_pid = {item["pid"]: item for key, item in snapshot.items() if key != "_scan_complete"}
    chain: list[str] = []
    seen = {record["pid"]}
    current = by_pid.get(record["ppid"])
    while current is not None and current["pid"] not in seen and len(chain) < MAX_LINEAGE_DEPTH:
        seen.add(current["pid"])
        chain.append(str(current.get("process_name", ""))[:64])
        current = by_pid.get(current["ppid"])
    return chain


def scan_processes(proc_root: Path = Path("/proc"), max_processes: int = 32768) -> dict[str, dict[str, Any]]:
    """Read a bounded snapshot of Linux processes: lineage, redacted command line, real and effective UID.

    Environments are never read and command lines are redacted and truncated.

    The identity is ``pid:start_ticks`` so a reused PID is a different process. The
    snapshot is marked incomplete when /proc entries could not be read for a reason other
    than the process exiting mid-scan, or when the bound is reached; callers must not infer
    process exits from an incomplete snapshot.
    """
    if not 1 <= max_processes <= 262144:
        raise ValueError("max_processes must be between 1 and 262144")
    snapshot: dict[str, dict[str, Any]] = {}
    complete = True
    try:
        entries = sorted((entry for entry in os.listdir(proc_root) if entry.isdecimal()), key=int)
    except OSError:
        return {"_scan_complete": {"complete": False}}
    for entry in entries:
        if len(snapshot) >= max_processes:
            complete = False
            break
        base = proc_root / entry
        try:
            stat_text = _read_proc_text(base / "stat")
            head, _, tail = stat_text.rpartition(")")
            fields = tail.split()
            if not head or len(fields) < 20 or not fields[1].lstrip("-").isdecimal() or not fields[19].isdecimal():
                complete = False
                continue
            pid = int(entry)
            ppid = int(fields[1])
            start_ticks = int(fields[19])
            name = head.partition("(")[2][:256]
            uid = -1
            euid = -1
            try:
                for line in _read_proc_text(base / "status").splitlines():
                    if line.startswith("Name:"):
                        name = line.partition(":")[2].strip()[:256] or name
                    elif line.startswith("Uid:"):
                        uid_fields = line.partition(":")[2].split()
                        uid = int(uid_fields[0])
                        euid = int(uid_fields[1]) if len(uid_fields) > 1 else uid
            except (OSError, ValueError, IndexError):
                complete = False
            try:
                executable = os.readlink(base / "exe")[:1024]
            except FileNotFoundError:
                executable = ""
            except OSError:
                executable = ""  # kernel threads and other users' processes are unreadable without privilege
            snapshot[f"{pid}:{start_ticks}"] = {
                "pid": pid, "ppid": ppid, "process_name": name, "parent_name": "",
                "executable": executable, "uid": uid, "euid": euid, "start_ticks": start_ticks,
                "cmdline": _read_cmdline(base / "cmdline"), "lineage": [],
            }
        except FileNotFoundError:
            continue  # the process exited between listing and reading; not a collection failure
        except (OSError, ValueError):
            complete = False
    names_by_pid = {record["pid"]: record["process_name"] for record in snapshot.values()}
    for record in snapshot.values():
        record["parent_name"] = names_by_pid.get(record["ppid"], "")
    for record in snapshot.values():
        record["lineage"] = process_lineage(snapshot, record)
    snapshot["_scan_complete"] = {"complete": complete}
    return snapshot


def privilege_escalation_indicator(item: dict[str, Any]) -> bool:
    """True when a process runs with effective root although a non-root user owns it.

    That is the normal shape of sudo/su/setuid helpers and also of a setuid-root abuse,
    so it raises review priority and is never treated as proof of compromise.
    """
    uid, euid = item.get("uid", -1), item.get("euid", -1)
    return isinstance(uid, int) and isinstance(euid, int) and euid == 0 and uid > 0


def process_events(previous: dict[str, Any], current: dict[str, Any],
                   observed_at: int | None = None) -> list[dict[str, Any]]:
    """Emit process start/end observations; the first scan establishes a baseline.

    Process-exit events are emitted only when both snapshots are complete. A
    permission-limited or truncated /proc scan must never imply that processes
    disappeared merely because they were not visible to the collector.
    """
    previous_complete = isinstance(previous.get("_scan_complete"), dict) and previous["_scan_complete"].get("complete") is True
    current_complete = isinstance(current.get("_scan_complete"), dict) and current["_scan_complete"].get("complete") is True
    previous_records = {key: value for key, value in previous.items() if key != "_scan_complete"}
    current_records = {key: value for key, value in current.items() if key != "_scan_complete"}
    if not previous_records:
        return []
    events: list[dict[str, Any]] = []
    for identity in sorted(set(current_records) - set(previous_records)):
        item = current_records[identity]
        raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode()
        event = event_record("process_start:" + identity, "process_start", raw, observed_at, cursor=boot_id())
        event["details"] = {
            "pid": item["pid"], "ppid": item["ppid"], "process": item["process_name"],
            "parent": item["parent_name"], "executable": item["executable"], "uid": item["uid"],
            "euid": item.get("euid", item["uid"]), "cmdline": item.get("cmdline", ""),
            "lineage": item.get("lineage", []), "start_ticks": item.get("start_ticks"),
        }
        executable = item["executable"].lower()
        event["severity"] = "medium" if executable.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) else "low"
        if privilege_escalation_indicator(item):
            event["details"]["privilege_indicator"] = "effective_root_without_root_owner"
            event["severity"] = "high" if event["severity"] == "medium" else "medium"
        events.append(event)
    if previous_complete and current_complete:
        for identity in sorted(set(previous_records) - set(current_records)):
            item = previous_records[identity]
            raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode()
            event = event_record("process_end:" + identity, "process_end", raw, observed_at, cursor=boot_id())
            event["details"] = {
                "pid": item.get("pid"), "ppid": item.get("ppid"),
                "process": item.get("process_name", ""), "executable": item.get("executable", ""),
                "uid": item.get("uid"),
            }
            event["severity"] = "info"
            events.append(event)
    return events

_RULE_EVENT = {"process_start": "process_start", "network_connection": "net_connect", "file_added": "file_create",
               "file_modified": "file_write", "file_missing": "file_delete"}


def apply_approved_rules(events: list[dict[str, Any]], rules_db: Path) -> dict[str, Any]:
    """Mark events that break a rule a person approved in the local threat memory. Nothing is blocked here: a match
    raises the event to high severity and names the rule, so the approval-gated response path can act on it.

    The rule store is trusted only if its hash-chained ledger verifies; otherwise every rule is ignored and the reason
    is reported."""
    from firstlight_threat_memory import ThreatMemory  # shipped beside the sensor; only needed when --rules is given

    memory = ThreatMemory(rules_db)
    try:
        ledger = memory.verify_ledger()
        if not ledger["ok"]:
            return {"rules": "ignored", "reason": ledger.get("problem", "ledger does not verify"), "matched": 0}
        matched = 0
        for event in events:
            kind = _RULE_EVENT.get(event.get("event_type"))
            if not kind:
                continue
            details = event.get("details") if isinstance(event.get("details"), dict) else {}
            probe = {"type": kind, "process": {"image": details.get("executable", "")}, "file": {"path": event.get("path", "")},
                     "net": {"dst_ip": details.get("remote_ip", "")}}
            hits = memory.check(probe, program_unknown=kind.startswith("file_"))
            if hits:
                matched += 1
                details["rule_matches"] = [{"rule_id": hit["id"], "kind": hit["rule"]["kind"]} for hit in hits[:10]]
                if kind.startswith("file_"):
                    details["rule_note"] = "file scans do not see which program made a change"
                event["details"] = details
                event["severity"] = "high"
        return {"rules": "checked", "approved": len(memory.rules("approved")), "matched": matched}
    finally:
        memory.close()


ANCHOR_SCHEMA = "satark.journal-anchor.v1"
MAX_JOURNAL_BYTES = 64 * 1024 * 1024
ZERO_HASH = "0" * 64


def _is_anchor(item: Any) -> bool:
    return (isinstance(item, dict) and item.get("schema") == ANCHOR_SCHEMA
            and isinstance(item.get("anchor_chain_hash"), str) and len(item["anchor_chain_hash"]) == 64)


def read_journal_state(journal: Path) -> tuple[bool, int, str, str]:
    """Return (valid, record_count, anchor_hash, last_chain_hash) for a journal.

    A compacted journal starts with one anchor line naming the chain hash of the
    last acknowledged record that was dropped. The chain is verified from there.
    """
    try:
        info = journal.lstat()
    except FileNotFoundError:
        return True, 0, ZERO_HASH, ZERO_HASH
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return False, 0, ZERO_HASH, ZERO_HASH
    try:
        fd = os.open(journal, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return False, 0, ZERO_HASH, ZERO_HASH
    anchor = previous_hash = ZERO_HASH
    count = 0
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False, 0, ZERO_HASH, ZERO_HASH
        with os.fdopen(fd, "rb", closefd=False) as handle:
            for number, raw in enumerate(handle):
                try:
                    item = json.loads(raw)
                    if number == 0 and _is_anchor(item):
                        anchor = previous_hash = item["anchor_chain_hash"]
                        continue
                    supplied = item.pop("chain_hash")
                    if item.get("previous_chain_hash") != previous_hash:
                        return False, count, anchor, previous_hash
                    if supplied != sha256(json.dumps(item, sort_keys=True, separators=(",", ":")).encode()):
                        return False, count, anchor, previous_hash
                    previous_hash = supplied
                    count += 1
                except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
                    return False, count, anchor, previous_hash
    finally:
        os.close(fd)
    return True, count, anchor, previous_hash


def append_hash_chain(journal: Path, events: list[dict[str, Any]], max_bytes: int = MAX_JOURNAL_BYTES) -> int:
    """Append JSONL events with a verifiable previous-hash chain and fsync.

    The spool is bounded: if the new records would exceed ``max_bytes`` nothing is
    written and ValueError is raised, so unacknowledged events are never dropped
    silently and the caller keeps its collection cursor.
    """
    journal.parent.mkdir(parents=True, exist_ok=True)
    try:
        info = journal.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise ValueError("journal must be a regular non-symlink file")
    valid, _, _, previous_hash = read_journal_state(journal)
    if not valid:
        raise ValueError("journal integrity check failed; refusing to append")
    lines = []
    for event in events:
        payload = {**event, "previous_chain_hash": previous_hash}
        chain_hash = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        payload["chain_hash"] = chain_hash
        lines.append(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        previous_hash = chain_hash
    if (info.st_size if info is not None else 0) + sum(len(line) for line in lines) > max_bytes:
        raise ValueError("journal spool is full; unacknowledged events are retained, upload or compact before collecting more")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(journal, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("journal must be a regular non-symlink file")
        with os.fdopen(fd, "ab", closefd=False) as handle:
            for line in lines:
                handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(fd)
    return len(lines)


def verify_hash_chain(journal: Path) -> tuple[bool, int]:
    valid, count, _, _ = read_journal_state(journal)
    return valid, count


def compact_journal(journal: Path, acknowledged_hash: str) -> int:
    """Drop records up to and including the acknowledged one; keep every later record.

    The result is written to a temporary file, fsynced and renamed over the journal,
    so a crash leaves either the old or the new journal. Returns records dropped.
    """
    valid, _, anchor, _ = read_journal_state(journal)
    if not valid:
        raise ValueError("journal integrity check failed; refusing to compact")
    if acknowledged_hash in (ZERO_HASH, anchor):
        return 0
    kept: list[bytes] = []
    dropped = 0
    found = False
    with journal.open("rb") as handle:
        for number, raw in enumerate(handle):
            item = json.loads(raw)
            if number == 0 and _is_anchor(item):
                continue
            if not found:
                dropped += 1
                found = item.get("chain_hash") == acknowledged_hash
                continue
            kept.append(raw)
    if not found:
        raise ValueError("acknowledged hash is not in the journal; refusing to compact")
    anchor_line = json.dumps({"schema": ANCHOR_SCHEMA, "anchor_chain_hash": acknowledged_hash}, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    temp = journal.with_name(journal.name + ".compact.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(anchor_line)
            out.writelines(kept)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, journal)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    directory_fd = os.open(journal.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return dropped


def load_json(path: Path) -> dict[str, Any]:
    """Load a bounded, regular state file without following a symlink."""
    try:
        fd = _open_regular_nofollow(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"state file cannot be opened safely: {exc.__class__.__name__}") from exc
    try:
        with os.fdopen(fd, "rb") as handle:
            if os.fstat(handle.fileno()).st_size > MAX_STATE_BYTES:
                raise ValueError("state file exceeds size limit")
            raw = handle.read(MAX_STATE_BYTES + 1)
    except OSError as exc:
        raise ValueError("state file is unreadable") from exc
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("state file exceeds size limit")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("state file is unreadable or malformed") from exc
    if not isinstance(value, dict):
        raise ValueError("state file must contain a JSON object")
    return value


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    """Write state via a private temporary file and atomic replacement."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(value, sort_keys=True, indent=2).encode("utf-8")
    if len(data) > MAX_STATE_BYTES:
        raise ValueError("state file exceeds size limit")
    fd, temporary = tempfile.mkstemp(prefix=".satark-state-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    auth = sub.add_parser("auth-log", help="collect selected events from a local Linux auth log")
    auth.add_argument("--path", type=Path, default=Path("/var/log/auth.log"))
    auth.add_argument("--journal", type=Path, required=True)
    fim = sub.add_parser("file-scan", help="scan explicit paths and compare with a prior manifest")
    fim.add_argument("--paths", nargs="+", type=Path, required=True)
    fim.add_argument("--state", type=Path, required=True)
    fim.add_argument("--journal", type=Path, required=True)
    proc = sub.add_parser("process-scan", help="snapshot Linux process starts and exits without command lines")
    proc.add_argument("--proc-root", type=Path, default=Path("/proc"))
    proc.add_argument("--state", type=Path, required=True)
    proc.add_argument("--journal", type=Path, required=True)
    collect = sub.add_parser("collect", help="run one bounded Linux telemetry collection cycle")
    collect.add_argument("--auth-log", type=Path, default=Path("/var/log/auth.log"))
    collect.add_argument("--auth-state", type=Path, required=True)
    collect.add_argument("--paths", nargs="+", type=Path, default=None,
                         help="paths to watch; defaults to existing SSH, sudo, cron, systemd and shell-startup locations")
    collect.add_argument("--file-state", type=Path, required=True)
    collect.add_argument("--process-state", type=Path, required=True)
    collect.add_argument("--network-state", type=Path, required=True)
    collect.add_argument("--journal", type=Path, required=True)
    collect.add_argument("--rules", type=Path, default=None,
                         help="threat memory database; events that break a rule a person approved are marked high")
    verify = sub.add_parser("verify-journal", help="verify the local hash chain")
    verify.add_argument("--journal", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "auth-log":
            events = parse_auth_log(args.path)
            count = append_hash_chain(args.journal, events)
            print(json.dumps({"status": "ok", "mode": "local_auth_log", "events_appended": count, "journal": str(args.journal)}))
        elif args.command == "file-scan":
            previous = load_json(args.state)
            current = scan_files(args.paths)
            advance_file_observation(previous, current)
            events = integrity_events(previous, current)
            count = append_hash_chain(args.journal, events)
            args.state.parent.mkdir(parents=True, exist_ok=True)
            write_json_atomic(args.state, current)
            print(json.dumps({"status": "ok", "mode": "local_file_integrity", "files_observed": len([key for key in current if key != "_scan_complete"]), "events_appended": count, "journal": str(args.journal)}))
        elif args.command == "process-scan":
            previous = load_json(args.state)
            current = scan_processes(args.proc_root)
            events = process_events(previous, current)
            count = append_hash_chain(args.journal, events)
            args.state.parent.mkdir(parents=True, exist_ok=True)
            write_json_atomic(args.state, current)
            print(json.dumps({"status": "ok", "mode": "linux_process_snapshot", "processes_observed": len([key for key in current if key != "_scan_complete"]), "events_appended": count, "journal": str(args.journal)}))
        elif args.command == "collect":
            auth_events, auth_cursor = parse_auth_log_incremental(args.auth_log, args.auth_state)
            previous_files = load_json(args.file_state)
            current_files = scan_files(args.paths or default_watch_paths())
            advance_file_observation(previous_files, current_files)
            file_changes = integrity_events(previous_files, current_files)
            previous_processes = load_json(args.process_state)
            current_processes = scan_processes()
            process_changes = process_events(previous_processes, current_processes)
            previous_network = load_json(args.network_state)
            current_network = scan_network_connections()
            network_changes = network_connection_events(previous_network, current_network)
            events = auth_events + file_changes + process_changes + network_changes
            rule_report = apply_approved_rules(events, args.rules) if args.rules else {"rules": "not configured"}
            count = append_hash_chain(args.journal, events)
            write_json_atomic(args.auth_state, auth_cursor)
            write_json_atomic(args.file_state, current_files)
            write_json_atomic(args.process_state, current_processes)
            write_json_atomic(args.network_state, current_network)
            print(json.dumps({
                "status": "ok", "mode": "firstlight_native_linux_cycle",
                "auth_events": len(auth_events), "file_events": len(file_changes),
                "process_events": len(process_changes), "network_events": len(network_changes), "events_appended": count,
                "files_observed": len([key for key in current_files if key != "_scan_complete"]),
                "processes_observed": len([key for key in current_processes if key != "_scan_complete"]),
                "connections_observed": len([key for key in current_network if key != "_scan_complete"]),
                "journal": str(args.journal), "rules": rule_report,
            }, separators=(",", ":")))
        else:
            ok, count = verify_hash_chain(args.journal)
            print(json.dumps({"status": "ok" if ok else "failed", "records_verified": count}))
            return 0 if ok else 2
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
