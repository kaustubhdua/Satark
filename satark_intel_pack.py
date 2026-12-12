"""Signed, versioned, offline threat-intelligence packs for File Guard.

A pack is a directory holding ``manifest.json``, ``manifest.sig`` and the data files the
manifest lists (``hashes.csv`` with SHA-256 indicators, optional ``rules.yar``). The manifest
carries a monotonically increasing version, a publisher, an expiry and the SHA-256 and size of
every file; the Ed25519 signature covers the canonical manifest. Nothing here touches the
network: packs arrive by file copy, and only keys the operator has explicitly trusted verify.

Installation is atomic and reversible. Each version is built in its own directory and made
current by replacing one pointer file; the previous version stays as the last known good. If the
active version later fails verification (corruption, tampering, expiry) ``active()`` falls back
to the last known good instead of silently using damaged data. Private signing keys never live
in this repository; ``generate_keypair`` writes them only where the publisher chooses.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path

from file_guard.intelligence import ThreatIntelligenceStore

SCHEMA = "satark.intel-pack.v1"
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_FILES = 8
ALLOWED_FILES = {"hashes.csv", "rules.yar"}
KEEP_VERSIONS = 4
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_KEY_ID = re.compile(r"^[0-9a-f]{16}$")


class PackError(ValueError):
    """A pack failed verification or could not be installed."""


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise PackError("signed intelligence packs need the 'cryptography' package") from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def generate_keypair(private_path: Path) -> str:
    """Write a new Ed25519 private key (mode 0600) and return the public key as hex."""
    _, serialization, private_cls, _ = _crypto()
    key = private_cls.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    private_path = Path(private_path)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw.hex().encode())
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _sha256_file(path: Path) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise PackError(f"{path.name} exceeds the size limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def build_pack(source: Path, destination: Path, *, private_key_hex: str, pack_id: str, version: int,
               publisher: str, valid_days: int = 90, now: int | None = None) -> dict:
    """Create a signed pack from ``source`` (containing hashes.csv and/or rules.yar)."""
    _, _, private_cls, _ = _crypto()
    if not _NAME.fullmatch(pack_id) or not isinstance(version, int) or version < 1 or not 1 <= len(publisher) <= 120:
        raise PackError("pack_id, version and publisher are invalid")
    now = int(time.time() if now is None else now)
    files = {}
    destination.mkdir(parents=True, exist_ok=False)
    for name in sorted(ALLOWED_FILES):
        item = Path(source) / name
        if item.is_file() and not item.is_symlink():
            shutil.copyfile(item, destination / name)
            digest, size = _sha256_file(destination / name)
            files[name] = {"sha256": digest, "size": size}
    if not files:
        raise PackError("a pack needs hashes.csv or rules.yar")
    key = private_cls.from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    public_raw = key.public_key().public_bytes(*_raw_public_encoding())
    manifest = {
        "schema": SCHEMA, "pack_id": pack_id, "version": version, "publisher": publisher,
        "key_id": key_id(public_raw), "created_unix": now, "expires_unix": now + valid_days * 86400,
        "files": files,
    }
    (destination / "manifest.json").write_bytes(canonical(manifest))
    (destination / "manifest.sig").write_text(key.sign(canonical(manifest)).hex())
    return manifest


def _raw_public_encoding():
    _, serialization, _, _ = _crypto()
    return serialization.Encoding.Raw, serialization.PublicFormat.Raw


class PackManager:
    """Verifies, installs, activates and rolls back signed packs under ``root``."""

    def __init__(self, root: Path, trusted_public_keys: dict[str, str] | list[str], revoked_key_ids: set[str] | None = None):
        keys = trusted_public_keys if isinstance(trusted_public_keys, list) else list(trusted_public_keys.values())
        self.trusted: dict[str, bytes] = {}
        for item in keys:
            raw = bytes.fromhex(item.strip())
            if len(raw) != 32:
                raise PackError("trusted keys must be 32-byte Ed25519 public keys in hex")
            self.trusted[key_id(raw)] = raw
        self.revoked = set(revoked_key_ids or ())
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "versions").mkdir(exist_ok=True)

    # ------------------------------------------------------------------ verify
    def verify(self, pack_dir: Path, now: int | None = None, minimum_version: int = 0, installed: bool = False) -> dict:
        _, _, _, public_cls = _crypto()
        invalid_signature = _crypto()[0]
        pack_dir = Path(pack_dir)
        if pack_dir.is_symlink() or not pack_dir.is_dir():
            raise PackError("pack must be a real directory")
        try:
            manifest_bytes = (pack_dir / "manifest.json").read_bytes()
            signature = bytes.fromhex((pack_dir / "manifest.sig").read_text().strip())
            manifest = json.loads(manifest_bytes)
        except (OSError, ValueError) as exc:
            raise PackError("manifest or signature is missing or unreadable") from exc
        if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
            raise PackError("unsupported pack schema")
        if manifest_bytes != canonical(manifest):
            raise PackError("manifest is not in canonical form")
        kid = manifest.get("key_id")
        if not isinstance(kid, str) or not _KEY_ID.fullmatch(kid):
            raise PackError("manifest key_id is invalid")
        if kid in self.revoked:
            raise PackError("signing key has been revoked")
        public_raw = self.trusted.get(kid)
        if public_raw is None:
            raise PackError("pack is signed by a key this installation does not trust")
        try:
            public_cls.from_public_bytes(public_raw).verify(signature, manifest_bytes)
        except invalid_signature as exc:
            raise PackError("signature does not match the manifest") from exc
        now = int(time.time() if now is None else now)
        version, expires = manifest.get("version"), manifest.get("expires_unix")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise PackError("version is invalid")
        if not isinstance(expires, int) or expires <= now:
            raise PackError("pack has expired")
        if version <= minimum_version:
            raise PackError("pack version is not newer than the installed version (rollback protection)")
        if not _NAME.fullmatch(str(manifest.get("pack_id", ""))):
            raise PackError("pack_id is invalid")
        files = manifest.get("files")
        if not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES or set(files) - ALLOWED_FILES:
            raise PackError("manifest lists unsupported files")
        present = {entry.name for entry in pack_dir.iterdir()} - {"manifest.json", "manifest.sig"} - ({"intel.sqlite"} if installed else set())
        if present != set(files):
            raise PackError("pack contains files that the manifest does not list")
        for name, meta in files.items():
            path = pack_dir / name
            if path.is_symlink() or not path.is_file():
                raise PackError(f"{name} is not a regular file")
            digest, size = _sha256_file(path)
            if digest != meta.get("sha256") or size != meta.get("size"):
                raise PackError(f"{name} does not match its signed hash")
        return manifest

    # ----------------------------------------------------------------- install
    def _state_path(self) -> Path:
        return self.root / "state.json"

    def _read_state(self) -> dict:
        try:
            state = json.loads(self._state_path().read_text())
            return state if isinstance(state, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_state(self, state: dict) -> None:
        fd, temporary = tempfile.mkstemp(prefix=".state-", dir=self.root)
        try:
            with os.fdopen(fd, "w") as handle:
                json.dump(state, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self._state_path())
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def install(self, pack_dir: Path, now: int | None = None) -> dict:
        """Verify, stage, build the lookup database and atomically make the pack current."""
        state = self._read_state()
        current = state.get("current") or {}
        manifest = self.verify(pack_dir, now, minimum_version=int(current.get("version", 0)))
        version_dir = self.root / "versions" / f"{manifest['pack_id']}-{manifest['version']}"
        if version_dir.exists():
            raise PackError("this pack version is already installed")
        stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=self.root))
        try:
            for name in list(manifest["files"]) + ["manifest.json", "manifest.sig"]:
                shutil.copyfile(Path(pack_dir) / name, stage / name)
            self.verify(stage, now, minimum_version=int(current.get("version", 0)))  # re-check the staged copy
            if "hashes.csv" in manifest["files"]:
                store = ThreatIntelligenceStore(stage / "intel.sqlite")
                with open(stage / "hashes.csv", newline="", encoding="utf-8") as handle:
                    result = store.import_csv(handle, f"{manifest['pack_id']}@{manifest['version']}")
                if result["inserted"] == 0:
                    raise PackError("hashes.csv produced no valid indicators")
            db_sha = _sha256_file(stage / "intel.sqlite")[0] if (stage / "intel.sqlite").is_file() else ""
            os.replace(stage, version_dir)
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
        record = {"pack_id": manifest["pack_id"], "version": manifest["version"], "dir": version_dir.name,
                  "publisher": manifest["publisher"], "expires_unix": manifest["expires_unix"],
                  "installed_unix": int(time.time() if now is None else now), "db_sha256": db_sha}
        self._write_state({"current": record, "last_known_good": current or None})
        self._prune(keep={record["dir"], (current or {}).get("dir")})
        return record

    def _prune(self, keep: set) -> None:
        versions = sorted((self.root / "versions").iterdir(), key=lambda item: item.stat().st_mtime, reverse=True)
        for old in versions[KEEP_VERSIONS:]:
            if old.name not in keep:
                shutil.rmtree(old, ignore_errors=True)

    # ------------------------------------------------------------------ use
    def _usable(self, record: dict | None, now: int | None) -> dict | None:
        if not record:
            return None
        directory = self.root / "versions" / str(record.get("dir", ""))
        try:
            manifest = self.verify(directory, now, installed=True)
            if "hashes.csv" in manifest["files"]:
                database = directory / "intel.sqlite"
                if not database.is_file() or _sha256_file(database)[0] != record.get("db_sha256"):
                    return None  # the derived lookup database is not covered by the signature, so it is pinned by hash
        except (PackError, OSError):
            return None
        return {"manifest": manifest, "dir": directory,
                "hash_db": directory / "intel.sqlite" if "hashes.csv" in manifest["files"] else None,
                "rules": directory / "rules.yar" if "rules.yar" in manifest["files"] else None}

    def active(self, now: int | None = None) -> dict | None:
        """The verified pack to use now, falling back to the last known good one."""
        state = self._read_state()
        usable = self._usable(state.get("current"), now)
        if usable:
            return {**usable, "source": "current"}
        usable = self._usable(state.get("last_known_good"), now)
        if usable:
            return {**usable, "source": "last_known_good"}
        return None

    def rollback(self, now: int | None = None) -> dict:
        state = self._read_state()
        previous = state.get("last_known_good")
        if not self._usable(previous, now):
            raise PackError("no verified previous version is available to roll back to")
        self._write_state({"current": previous, "last_known_good": None})
        return previous

    def status(self, now: int | None = None) -> dict:
        state = self._read_state()
        active = self.active(now)
        return {"current": state.get("current"), "last_known_good": state.get("last_known_good"),
                "active_source": active["source"] if active else None,
                "active_version": active["manifest"]["version"] if active else None}
