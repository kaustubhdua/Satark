"""File Guard recovery: encrypted, tamper-evident snapshots, change detection, approved restores and verification.

Offline. Nothing leaves the machine. Keys are generated locally (32 random bytes each), stored only in a key file the
owner can read, never logged or returned. Snapshot contents are encrypted at rest (AES-256-GCM), manifests are
authenticated (HMAC-SHA256) and chained, and a separately authenticated high-water mark makes a deleted or replayed
newer snapshot visible instead of letting an old one silently become "latest" (a rollback attack).

A restore only runs with an approval token issued for that exact plan, never overwrites a file that changed after the
plan was made, keeps the replaced copy in quarantine (nothing is deleted), and writes an append-only, hash-chained
journal so an interrupted restore can be recognised and finished safely.

Desktop only: it is not part of the Android copy of File Guard, whose storage access cannot restore arbitrary files.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - the recovery store refuses to run without encryption support
    AESGCM = None  # type: ignore[assignment]
    InvalidTag = Exception  # type: ignore[assignment,misc]

FORMAT = "satark.file-guard.recovery.v1"
MAX_FILES = 20_000
MAX_FILE_BYTES = 64 * 1024 * 1024
HASH_CHUNK = 1024 * 1024


class RecoveryError(Exception):
    """A refusal with a reason a person can act on."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_private(path: Path, data: bytes) -> None:
    """Write a file only the owner can read, atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


# ---------------------------------------------------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------------------------------------------------

class KeyRing:
    """Local keys: one active key id, older ids kept only to read and verify older snapshots until resealed."""

    def __init__(self, path: Path):
        self.path = Path(path)
        if not self.path.exists():
            self._data = {"format": FORMAT, "active": "", "keys": {}}
            self.rotate()
        else:
            if os.name == "posix" and stat.S_IMODE(self.path.stat().st_mode) & 0o077:
                raise RecoveryError(f"{self.path} can be read by other users; run: chmod 600 {self.path}")
            self._data = json.loads(self.path.read_text(encoding="utf-8"))
            if self._data.get("format") != FORMAT or self._data.get("active") not in self._data.get("keys", {}):
                raise RecoveryError("The recovery key file is not a SATARK key file or has no active key.")

    def __repr__(self) -> str:  # never show key material
        return f"KeyRing(path={str(self.path)!r}, active={self.active_id!r}, keys={len(self._data['keys'])})"

    @property
    def active_id(self) -> str:
        return self._data["active"]

    def ids(self) -> list[str]:
        return sorted(self._data["keys"])

    def _key(self, kid: str, purpose: str) -> bytes:
        entry = self._data["keys"].get(kid)
        if not entry:
            raise RecoveryError(f"Key {kid} is not in the key file; snapshots sealed with it cannot be verified.")
        return base64.b64decode(entry[purpose])

    def mac(self, kid: str, message: bytes) -> str:
        return hmac.new(self._key(kid, "mac"), message, hashlib.sha256).hexdigest()

    def check_mac(self, kid: str, message: bytes, tag: str) -> bool:
        try:
            return hmac.compare_digest(self.mac(kid, message), str(tag))
        except RecoveryError:
            return False

    def encrypt(self, plaintext: bytes, aad: bytes) -> bytes:
        if AESGCM is None:
            raise RecoveryError("Encryption at rest needs the 'cryptography' package (pip install cryptography).")
        nonce = secrets.token_bytes(12)
        kid = self.active_id.encode("ascii")
        return b"SG1" + bytes([len(kid)]) + kid + nonce + AESGCM(self._key(self.active_id, "enc")).encrypt(nonce, plaintext, aad)

    def decrypt(self, blob: bytes, aad: bytes) -> bytes:
        if AESGCM is None:
            raise RecoveryError("Encryption at rest needs the 'cryptography' package (pip install cryptography).")
        if blob[:3] != b"SG1" or len(blob) < 5:
            raise RecoveryError("A stored copy is not in the expected format.")
        size = blob[3]
        kid = blob[4:4 + size].decode("ascii", "replace")
        nonce = blob[4 + size:16 + size]
        try:
            return AESGCM(self._key(kid, "enc")).decrypt(nonce, blob[16 + size:], aad)
        except InvalidTag:
            raise RecoveryError("A stored copy failed its integrity check (corrupted or altered).") from None

    def rotate(self) -> str:
        """Make a new active key. Older keys stay readable until reseal() rewrites everything under the new key."""
        kid = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
        self._data["keys"][kid] = {"mac": base64.b64encode(secrets.token_bytes(32)).decode(),
                                   "enc": base64.b64encode(secrets.token_bytes(32)).decode(), "created": int(time.time())}
        self._data["active"] = kid
        _write_private(self.path, _canonical(self._data))
        return kid

    def retire(self, kid: str) -> None:
        if kid == self.active_id:
            raise RecoveryError("The active key cannot be retired; rotate first.")
        self._data["keys"].pop(kid, None)
        _write_private(self.path, _canonical(self._data))


# ---------------------------------------------------------------------------------------------------------------------
# Snapshot store
# ---------------------------------------------------------------------------------------------------------------------

def _safe_relpath(rel: str) -> str:
    """A manifest path must stay inside the protected root: no absolute paths, '..', or drive letters."""
    text = str(rel).replace("\\", "/")
    pure = PurePosixPath(text)
    if not text or pure.is_absolute() or ".." in pure.parts or ":" in text or text.startswith("/") or "\x00" in text:
        raise RecoveryError(f"Refusing an unsafe path in a snapshot: {rel!r}")
    return str(pure)


def _walk(root: Path, limit: int = MAX_FILES) -> Iterable[tuple[str, Path]]:
    """Regular files under root, never following symbolic links."""
    count = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(current) / d).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            try:
                info = path.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            count += 1
            if count > limit:
                raise RecoveryError(f"More than {limit} files under {root}; protect a smaller folder.")
            yield path.relative_to(root).as_posix(), path


class SnapshotStore:
    """Encrypted content store plus authenticated, chained manifests for one protected folder."""

    def __init__(self, store_dir: Path, keyring: KeyRing):
        self.dir = Path(store_dir)
        self.keys = keyring
        for sub in ("blobs", "manifests", "quarantine"):
            (self.dir / sub).mkdir(parents=True, exist_ok=True)
        self.journal = Journal(self.dir / "journal.log", keyring)

    # --- state (high-water mark) -----------------------------------------------------------------------------------
    def _state(self) -> dict[str, Any]:
        path = self.dir / "state.json"
        if not path.exists():
            return {"seq": 0, "manifest_hash": ""}
        data = json.loads(path.read_text(encoding="utf-8"))
        body = {"seq": data.get("seq"), "manifest_hash": data.get("manifest_hash")}
        if not self.keys.check_mac(data.get("kid", ""), _canonical(body), data.get("mac", "")):
            raise RecoveryError("The recovery state file has been altered; snapshots cannot be trusted until checked.")
        return body

    def _save_state(self, seq: int, manifest_hash: str) -> None:
        body = {"seq": seq, "manifest_hash": manifest_hash}
        kid = self.keys.active_id
        _write_private(self.dir / "state.json", _canonical({**body, "kid": kid, "mac": self.keys.mac(kid, _canonical(body))}))

    # --- blobs ------------------------------------------------------------------------------------------------------
    def _blob_path(self, digest: str) -> Path:
        return self.dir / "blobs" / digest[:2] / (digest + ".bin")

    def _put_blob(self, path: Path) -> str:
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            raise RecoveryError(f"{path.name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB; not snapshotted.")
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        target = self._blob_path(digest)
        if not target.exists():
            _write_private(target, self.keys.encrypt(data, digest.encode("ascii")))
        return digest

    def read_blob(self, digest: str) -> bytes:
        target = self._blob_path(digest)
        if not target.exists():
            raise RecoveryError(f"The stored copy {digest[:12]}… is missing.")
        data = self.keys.decrypt(target.read_bytes(), digest.encode("ascii"))
        if hashlib.sha256(data).hexdigest() != digest:
            raise RecoveryError(f"The stored copy {digest[:12]}… does not match its fingerprint.")
        return data

    # --- manifests --------------------------------------------------------------------------------------------------
    def snapshot(self, root: Path, label: str = "") -> dict[str, Any]:
        """Take a trusted snapshot of every regular file under root. Run it while the folder is known to be good."""
        root = Path(root).resolve()
        if not root.is_dir():
            raise RecoveryError(f"{root} is not a folder.")
        files, skipped = {}, []
        for rel, path in _walk(root):
            try:
                files[rel] = {"sha256": self._put_blob(path), "size": path.stat().st_size, "mode": stat.S_IMODE(path.stat().st_mode)}
            except RecoveryError as error:
                skipped.append({"path": rel, "reason": str(error)})
        verified = self.recovery_points()
        previous = verified["points"][-1] if verified["points"] else None
        state = self._state()
        seq = max(state["seq"], previous["seq"] if previous else 0) + 1
        body = {"format": FORMAT, "seq": seq, "created_at": time.time(), "root": str(root), "label": label[:200],
                "prev_hash": previous["hash"] if previous else "", "files": files, "skipped": skipped}
        kid = self.keys.active_id
        manifest = {**body, "kid": kid, "mac": self.keys.mac(kid, _canonical(body))}
        manifest_hash = hashlib.sha256(_canonical(body)).hexdigest()
        _write_private(self.dir / "manifests" / f"{seq:08d}.json", _canonical(manifest))
        self._save_state(seq, manifest_hash)
        self.journal.append({"op": "snapshot", "seq": seq, "files": len(files), "manifest_hash": manifest_hash})
        return {**body, "hash": manifest_hash}

    def recovery_points(self) -> dict[str, Any]:
        """Verify every manifest: MAC, file name, chain and high-water mark. Returns trusted points and problems."""
        problems, points = [], []
        state = self._state()
        previous_hash = ""
        for path in sorted((self.dir / "manifests").glob("*.json")):
            try:
                manifest = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                problems.append(f"{path.name}: unreadable")
                continue
            body = {k: v for k, v in manifest.items() if k not in {"kid", "mac"}}
            if not self.keys.check_mac(manifest.get("kid", ""), _canonical(body), manifest.get("mac", "")):
                problems.append(f"{path.name}: authentication failed (altered or sealed with an unknown key)")
                continue
            if path.name != f"{body.get('seq', -1):08d}.json":
                problems.append(f"{path.name}: sequence number does not match its file name (replayed or renamed)")
                continue
            if body.get("prev_hash", "") != previous_hash:
                problems.append(f"{path.name}: does not follow the previous trusted snapshot (chain broken)")
                continue
            digest = hashlib.sha256(_canonical(body)).hexdigest()
            points.append({**body, "hash": digest})
            previous_hash = digest
        rollback = bool(state["seq"]) and (not points or points[-1]["seq"] < state["seq"] or points[-1]["hash"] != state["manifest_hash"])
        if rollback:
            problems.append(f"The newest trusted snapshot should be number {state['seq']}, but the newest that verifies is "
                            f"{points[-1]['seq'] if points else 'none'}: newer snapshots were deleted, altered or replaced. "
                            "Treat older recovery points with care; an attacker may want you to restore an older version.")
        return {"points": points, "problems": problems, "rollback_suspected": rollback}

    def changes(self, root: Path, point: dict[str, Any]) -> dict[str, list[str]]:
        root = Path(root).resolve()
        current = {rel: path for rel, path in _walk(root)}
        expected = point["files"]
        modified = [rel for rel in expected if rel in current and _sha256_file(current[rel]) != expected[rel]["sha256"]]
        deleted = [rel for rel in expected if rel not in current]
        added = [rel for rel in current if rel not in expected]
        mode = [rel for rel in expected if rel in current and rel not in modified
                and stat.S_IMODE(current[rel].stat().st_mode) != expected[rel]["mode"] and os.name == "posix"]
        return {"modified": sorted(modified), "deleted": sorted(deleted), "added": sorted(added), "permissions": sorted(mode)}

    # --- planning ---------------------------------------------------------------------------------------------------
    def plan(self, root: Path, *, affected: Iterable[str] | None = None, before: float | None = None) -> dict[str, Any]:
        """Recommend a recovery plan. `affected` (relative paths, e.g. from a FIRSTLIGHT chain) narrows it; `before`
        picks the newest trusted snapshot taken before an incident time."""
        root = Path(root).resolve()
        verified = self.recovery_points()
        usable = [p for p in verified["points"] if p["root"] == str(root) and (before is None or p["created_at"] < before)]
        if not usable:
            raise RecoveryError("There is no trusted snapshot of this folder" + (" from before the incident." if before else "."))
        baseline = usable[-1]
        diff = self.changes(root, baseline)
        scope = {_safe_relpath(item) for item in affected} if affected is not None else None
        actions, notes = [], []
        for rel in diff["modified"] + diff["deleted"] + diff["permissions"]:
            if scope is not None and rel not in scope:
                notes.append({"path": rel, "note": "changed, but not linked to the incident; left as it is"})
                continue
            action = self._restore_action(root, rel, usable)
            actions.append(action)
        for rel in diff["added"]:
            if scope is not None and rel in scope:
                current = root / rel
                actions.append({"action": "quarantine", "path": rel, "current_sha256": _sha256_file(current),
                                "reason": "created during the incident; moved to quarantine, not deleted"})
            else:
                notes.append({"path": rel, "note": "new since the snapshot; review it, nothing will be done"})
        plan = {"format": FORMAT, "root": str(root), "baseline_seq": baseline["seq"],
                "baseline_time": baseline["created_at"], "actions": actions, "notes": notes,
                "warnings": verified["problems"], "rollback_suspected": verified["rollback_suspected"],
                "summary": _plan_summary(actions)}
        plan["plan_id"] = hashlib.sha256(_canonical(plan)).hexdigest()
        return plan

    def _restore_action(self, root: Path, rel: str, usable: list[dict[str, Any]]) -> dict[str, Any]:
        current = root / rel
        current_sha = _sha256_file(current) if current.is_file() and not current.is_symlink() else None
        tried = []
        for point in reversed(usable):
            entry = point["files"].get(rel)
            if not entry:
                continue
            try:
                self.read_blob(entry["sha256"])
            except RecoveryError as error:
                tried.append(f"snapshot {point['seq']}: {error}")
                continue
            if current_sha == entry["sha256"]:
                return {"action": "restore_permissions", "path": rel, "sha256": entry["sha256"], "mode": entry["mode"],
                        "from_seq": point["seq"], "current_sha256": current_sha, "checked": tried}
            return {"action": "restore", "path": rel, "sha256": entry["sha256"], "mode": entry["mode"], "from_seq": point["seq"],
                    "current_sha256": current_sha, "checked": tried}
        return {"action": "unrecoverable", "path": rel, "current_sha256": current_sha,
                "reason": "no trusted snapshot holds an intact copy", "checked": tried}

    def approve(self, plan: dict[str, Any]) -> str:
        """Issue the approval token for this exact plan. Call it only after a person has read and accepted the plan."""
        self._check_plan_id(plan)
        token = self.keys.mac(self.keys.active_id, b"approve:" + plan["plan_id"].encode("ascii"))
        self.journal.append({"op": "approved", "plan_id": plan["plan_id"], "actions": len(plan["actions"])})
        return token

    @staticmethod
    def _check_plan_id(plan: dict[str, Any]) -> None:
        body = {k: v for k, v in plan.items() if k != "plan_id"}
        if hashlib.sha256(_canonical(body)).hexdigest() != plan.get("plan_id"):
            raise RecoveryError("The plan was changed after it was made; make a new plan.")

    # --- applying ---------------------------------------------------------------------------------------------------
    def apply(self, plan: dict[str, Any], token: str) -> dict[str, Any]:
        """Carry out an approved plan, then verify every restored file. Replaced copies go to quarantine."""
        self._check_plan_id(plan)
        if not self.keys.check_mac(self.keys.active_id, b"approve:" + plan["plan_id"].encode("ascii"), token):
            raise RecoveryError("This plan has not been approved (missing or wrong approval token).")
        root = Path(plan["root"])
        quarantine = self.dir / "quarantine" / plan["plan_id"][:16]
        results = []
        started = time.perf_counter()
        for action in plan["actions"]:
            rel = _safe_relpath(action["path"])
            target = root / rel
            if action["action"] == "unrecoverable":
                results.append({"path": rel, "status": "skipped", "reason": action["reason"]})
                continue
            if _has_symlink(root, rel):
                results.append({"path": rel, "status": "refused", "reason": "a symbolic link is in the way"})
                continue
            now_sha = _sha256_file(target) if target.is_file() else None
            if now_sha != action.get("current_sha256"):
                results.append({"path": rel, "status": "skipped", "reason": "the file changed after the plan was made"})
                continue
            self.journal.append({"op": "intent", "plan_id": plan["plan_id"], "root": str(root), "action": action["action"], "path": rel,
                                 "sha256": action.get("sha256", ""), "replaced": now_sha or ""})
            if now_sha is not None:
                saved = quarantine / rel
                saved.parent.mkdir(parents=True, exist_ok=True)
                _write_private(saved, target.read_bytes())
            if action["action"] == "quarantine":
                target.unlink()
                status = "quarantined"
            elif action["action"] == "restore_permissions":
                os.chmod(target, action["mode"])
                status = "permissions restored"
            else:
                data = self.read_blob(action["sha256"])
                target.parent.mkdir(parents=True, exist_ok=True)
                tmp = target.with_name("." + target.name + ".satark-restore")
                with open(tmp, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp, action["mode"])
                os.replace(tmp, target)
                status = "restored"
            self.journal.append({"op": "done", "plan_id": plan["plan_id"], "path": rel, "status": status})
            results.append({"path": rel, "status": status})
        verification = self.verify(plan)
        elapsed = time.perf_counter() - started
        self.journal.append({"op": "verified", "plan_id": plan["plan_id"], "ok": verification["ok"]})
        return {"results": results, "verification": verification, "seconds": round(elapsed, 4),
                "quarantine": str(quarantine)}

    def verify(self, plan: dict[str, Any]) -> dict[str, Any]:
        root = Path(plan["root"])
        failures = []
        for action in plan["actions"]:
            target = root / action["path"]
            if action["action"] in {"restore", "restore_permissions"}:
                if not target.is_file() or _sha256_file(target) != action["sha256"]:
                    failures.append(action["path"])
            elif action["action"] == "quarantine" and target.exists():
                failures.append(action["path"])
        return {"ok": not failures, "failed": failures,
                "checked": sum(1 for a in plan["actions"] if a["action"] != "unrecoverable")}

    def recover_interrupted(self) -> list[dict[str, Any]]:
        """Find restore steps that started but never finished (power loss, crash) and report their state."""
        check = self.journal.verify()
        if not check["ok"]:
            raise RecoveryError("The recovery journal was altered (" + check["problem"] + "); check the folder by hand.")
        pending: dict[tuple[str, str], dict[str, Any]] = {}
        for entry in self.journal.entries():
            key = (entry.get("plan_id", ""), entry.get("path", ""))
            if entry.get("op") == "intent":
                pending[key] = entry
            elif entry.get("op") == "done":
                pending.pop(key, None)
        report = []
        for (plan_id, rel), entry in pending.items():
            target = Path(entry["root"]) / _safe_relpath(rel) if entry.get("root") else None
            leftover = target.with_name("." + target.name + ".satark-restore") if target else None
            if leftover and leftover.exists():
                leftover.unlink()  # a half-written temporary copy, never the user's file
            done = bool(target and target.is_file() and entry.get("sha256") and _sha256_file(target) == entry["sha256"])
            report.append({"plan_id": plan_id, "path": rel, "state": "completed before the interruption" if done
                           else "not completed; make and approve a new plan"})
        return report

    # --- key rotation -----------------------------------------------------------------------------------------------
    def reseal(self) -> dict[str, int]:
        """After KeyRing.rotate(): re-encrypt every stored copy and re-authenticate every trusted manifest and the
        state file under the active key, so the old key can be retired. Untrusted manifests are left untouched."""
        verified = self.recovery_points()
        if verified["problems"]:
            raise RecoveryError("Resolve these first: " + "; ".join(verified["problems"]))
        blobs = 0
        for path in (self.dir / "blobs").glob("*/*.bin"):
            digest = path.stem
            data = self.read_blob(digest)
            _write_private(path, self.keys.encrypt(data, digest.encode("ascii")))
            blobs += 1
        kid = self.keys.active_id
        for point in verified["points"]:
            body = {k: v for k, v in point.items() if k != "hash"}
            _write_private(self.dir / "manifests" / f"{point['seq']:08d}.json",
                           _canonical({**body, "kid": kid, "mac": self.keys.mac(kid, _canonical(body))}))
        state = self._state()
        self._save_state(state["seq"], state["manifest_hash"])
        self.journal.reseal()
        self.journal.append({"op": "resealed", "key": kid, "blobs": blobs, "manifests": len(verified["points"])})
        return {"blobs": blobs, "manifests": len(verified["points"])}


def _has_symlink(root: Path, rel: str) -> bool:
    current = Path(root)
    for part in PurePosixPath(rel).parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _plan_summary(actions: list[dict[str, Any]]) -> str:
    counts: dict[str, int] = {}
    for action in actions:
        counts[action["action"]] = counts.get(action["action"], 0) + 1
    words = {"restore": "restore", "restore_permissions": "reset permissions on", "quarantine": "quarantine",
             "unrecoverable": "cannot recover"}
    return "; ".join(f"{words[k]} {v} file{'s' if v != 1 else ''}" for k, v in sorted(counts.items())) or "nothing to do"


class Journal:
    """Append-only journal; each line carries the hash of the previous line and a MAC, so edits are detectable."""

    def __init__(self, path: Path, keyring: KeyRing):
        self.path = Path(path)
        self.keys = keyring

    def _last_hash(self) -> str:
        if not self.path.exists():
            return ""
        last = ""
        with open(self.path, "rb") as handle:
            for line in handle:
                if line.strip():
                    last = line
        return hashlib.sha256(last.strip()).hexdigest() if last else ""

    def append(self, record: dict[str, Any]) -> None:
        body = {**record, "time": time.time(), "prev": self._last_hash()}
        kid = self.keys.active_id
        line = _canonical({**body, "kid": kid, "mac": self.keys.mac(kid, _canonical(body))})
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as handle:
            handle.write(line + b"\n")
            handle.flush()
            os.fsync(handle.fileno())

    def reseal(self) -> None:
        """Re-authenticate every line under the active key (after verifying it under the key that wrote it)."""
        check = self.verify()
        if not check["ok"]:
            raise RecoveryError("The recovery journal was altered (" + check["problem"] + "); it was not resealed.")
        entries = self.entries()
        tmp = self.path.with_name(self.path.name + ".reseal")
        if tmp.exists():
            tmp.unlink()
        previous, kid = "", self.keys.active_id
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            for entry in entries:
                body = {k: v for k, v in entry.items() if k not in {"kid", "mac", "prev"}}
                body["prev"] = previous
                line = _canonical({**body, "kid": kid, "mac": self.keys.mac(kid, _canonical(body))})
                handle.write(line + b"\n")
                previous = hashlib.sha256(line).hexdigest()
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.path)

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        for raw in self.path.read_bytes().splitlines():
            if not raw.strip():
                continue
            try:
                out.append(json.loads(raw))
            except ValueError:
                break  # a torn final line from a crash: everything before it still counts
        return out

    def verify(self) -> dict[str, Any]:
        previous, count = "", 0
        for raw in self.path.read_bytes().splitlines() if self.path.exists() else []:
            if not raw.strip():
                continue
            try:
                entry = json.loads(raw)
            except ValueError:
                return {"ok": False, "entries": count, "problem": f"line {count + 1} is torn or not valid JSON"}
            body = {k: v for k, v in entry.items() if k not in {"kid", "mac"}}
            if body.get("prev") != previous or not self.keys.check_mac(entry.get("kid", ""), _canonical(body), entry.get("mac", "")):
                return {"ok": False, "entries": count, "problem": f"line {count + 1} was altered, removed or reordered"}
            previous = hashlib.sha256(raw.strip()).hexdigest()
            count += 1
        return {"ok": True, "entries": count}


# ---------------------------------------------------------------------------------------------------------------------
# Command line: python -m file_guard.recovery {snapshot,status,plan,apply,rotate-key,recover-interrupted}
# ---------------------------------------------------------------------------------------------------------------------

def _investigation_paths(path: Path, root: Path) -> list[str]:
    """Relative paths under `root` that an exported investigation says the attack changed or deleted."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    chains = data.get("chains") if isinstance(data, dict) else None
    if not isinstance(chains, list):
        raise RecoveryError("That file is not a SATARK investigation export (no chains).")
    prefix = str(Path(root).resolve()).replace("\\", "/").rstrip("/") + "/"
    fold = os.name == "nt"
    known = {}
    for rel, _ in _walk(root):
        known[(prefix + rel).lower() if fold else prefix + rel] = rel
    out = set()
    for chain in chains:
        affected = chain.get("affected", {}) if isinstance(chain, dict) else {}
        for item in list(affected.get("files_changed", [])) + list(affected.get("files_deleted", [])):
            text = str(item).replace("\\", "/")
            key = text.lower() if fold else text
            if key.startswith(prefix.lower() if fold else prefix):
                out.add(known.get(key) or _safe_relpath(text[len(prefix):]))
    return sorted(out)


def _print_plan(plan: dict[str, Any]) -> None:
    print(f"Plan {plan['plan_id'][:12]} from trusted snapshot #{plan['baseline_seq']}: {plan['summary']}")
    for action in plan["actions"][:40]:
        print(f"  {action['action']:<20} {action['path']}" + (f"  ({action['reason']})" if action.get("reason") else ""))
    if len(plan["actions"]) > 40:
        print(f"  ... and {len(plan['actions']) - 40} more")
    for note in plan["notes"][:10]:
        print(f"  note: {note['path']}: {note['note']}")
    for warning in plan["warnings"]:
        print("  WARNING: " + warning)


def main(argv: list[str] | None = None) -> int:
    import argparse
    from datetime import datetime

    parser = argparse.ArgumentParser(prog="python -m file_guard.recovery", description="File Guard offline recovery.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("snapshot", "status", "plan", "apply", "rotate-key", "recover-interrupted"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--store", type=Path, required=True, help="folder for encrypted snapshots, keys and journal")
        cmd.add_argument("--keys", type=Path, help="key file (default: STORE/keys.json)")
        if name in {"snapshot", "plan"}:
            cmd.add_argument("--folder", type=Path, required=True)
        if name == "snapshot":
            cmd.add_argument("--label", default="")
        if name == "plan":
            cmd.add_argument("--investigation", type=Path, help="satark-investigation.json exported from the Trace an attack page")
            cmd.add_argument("--before", help="use the newest snapshot taken before this time (ISO 8601 with a time zone)")
            cmd.add_argument("--out", type=Path, default=Path("plan.json"))
        if name == "apply":
            cmd.add_argument("--plan", type=Path, required=True)
            cmd.add_argument("--approve", help="the first 8 characters of the plan id, to approve without a prompt")
    args = parser.parse_args(argv)
    try:
        store = SnapshotStore(args.store, KeyRing(args.keys or args.store / "keys.json"))
        if args.command == "snapshot":
            manifest = store.snapshot(args.folder, args.label)
            print(f"Snapshot #{manifest['seq']}: {len(manifest['files'])} files, {len(manifest['skipped'])} skipped.")
            for item in manifest["skipped"][:10]:
                print(f"  skipped {item['path']}: {item['reason']}")
        elif args.command == "status":
            points = store.recovery_points()
            journal = store.journal.verify()
            print(f"{len(points['points'])} trusted snapshot(s); journal {'intact' if journal['ok'] else 'ALTERED: ' + journal['problem']}.")
            for point in points["points"][-5:]:
                when = datetime.fromtimestamp(point["created_at"]).isoformat(timespec="seconds")
                print(f"  #{point['seq']} {when} {len(point['files'])} files {point['root']} {point['label']}")
            for problem in points["problems"]:
                print("  PROBLEM: " + problem)
            return 0 if journal["ok"] and not points["problems"] else 3
        elif args.command == "plan":
            affected = _investigation_paths(args.investigation, args.folder) if args.investigation else None
            before = None
            if args.before:
                parsed = datetime.fromisoformat(args.before.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise RecoveryError("--before needs a time zone, for example 2026-12-21T10:00:00Z")
                before = parsed.timestamp()
            plan = store.plan(args.folder, affected=affected, before=before)
            _write_private(args.out, json.dumps(plan, indent=2).encode("utf-8"))
            _print_plan(plan)
            print(f"Saved to {args.out}. Nothing has been changed. Read it, then run: apply --plan {args.out}")
        elif args.command == "apply":
            plan = json.loads(args.plan.read_text(encoding="utf-8"))
            _print_plan(plan)
            typed = args.approve if args.approve is not None else input("Type the first 8 characters of the plan id to approve: ")
            if len(typed.strip()) < 8 or not plan.get("plan_id", "").startswith(typed.strip()):
                print("Not approved. Nothing was changed.")
                return 4
            result = store.apply(plan, store.approve(plan))
            for row in result["results"]:
                print(f"  {row['status']:<22} {row['path']}" + (f"  ({row['reason']})" if row.get("reason") else ""))
            verification = result["verification"]
            print(f"Verified: {verification['ok']} ({verification['checked']} checked). Replaced copies: {result['quarantine']}")
            return 0 if verification["ok"] else 5
        elif args.command == "rotate-key":
            old = store.keys.active_id
            store.keys.rotate()
            counts = store.reseal()
            store.keys.retire(old)
            print(f"New key active; resealed {counts['blobs']} stored copies and {counts['manifests']} snapshots; old key removed.")
        elif args.command == "recover-interrupted":
            report = store.recover_interrupted()
            print("No interrupted restore." if not report else "\n".join(f"  {r['path']}: {r['state']}" for r in report))
    except RecoveryError as error:
        print("Refused: " + str(error))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
