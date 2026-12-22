"""Offline threat memory: what this device has seen, decided and recovered, kept in one local SQLite file.

Stores event fingerprints (never file contents), investigation summaries, suspicious patterns, rules a person has
approved, recovery history and device context. Every write is also appended to a hash-chained ledger so a silent
edit or deletion of history is detectable. No network access and no outside AI service.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, time REAL, type TEXT, host TEXT, program TEXT, target TEXT);
CREATE TABLE IF NOT EXISTS investigations (id INTEGER PRIMARY KEY, created REAL, confidence TEXT, root_program TEXT,
    findings TEXT, indicators TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, created REAL, status TEXT CHECK (status IN ('proposed','approved','rejected')),
    rule TEXT, source TEXT, decided REAL, decided_by TEXT);
CREATE TABLE IF NOT EXISTS recoveries (id INTEGER PRIMARY KEY, created REAL, plan_id TEXT, ok INTEGER, files INTEGER, seconds REAL, detail TEXT);
CREATE TABLE IF NOT EXISTS context (key TEXT PRIMARY KEY, value TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS ledger (seq INTEGER PRIMARY KEY, time REAL, kind TEXT, body_sha256 TEXT, prev TEXT, hash TEXT);
"""
RULE_KINDS = {"deny_write_dir", "deny_execute_dir", "deny_execute_file", "block_peer"}
MAX_TEXT = 4096


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class ThreatMemory:
    def __init__(self, path: Path | str):
        self.db = sqlite3.connect(str(path))
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # --- ledger --------------------------------------------------------------------------------------------------
    def _ledger(self, kind: str, body: Any) -> None:
        row = self.db.execute("SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row[0] if row else ""
        body_hash = hashlib.sha256(_canonical(body).encode()).hexdigest()
        now = time.time()
        digest = hashlib.sha256(_canonical([now, kind, body_hash, prev]).encode()).hexdigest()
        self.db.execute("INSERT INTO ledger (time, kind, body_sha256, prev, hash) VALUES (?,?,?,?,?)", (now, kind, body_hash, prev, digest))

    def verify_ledger(self) -> dict[str, Any]:
        prev, count = "", 0
        for when, kind, body_hash, stored_prev, digest in self.db.execute("SELECT time, kind, body_sha256, prev, hash FROM ledger ORDER BY seq"):
            if stored_prev != prev or hashlib.sha256(_canonical([when, kind, body_hash, prev]).encode()).hexdigest() != digest:
                return {"ok": False, "entries": count, "problem": f"ledger entry {count + 1} was altered or removed"}
            prev, count = digest, count + 1
        # A rule switched to 'approved' by editing the database directly has no matching ledger entry.
        approvals = {h for (h,) in self.db.execute("SELECT body_sha256 FROM ledger WHERE kind = 'rule.approved'")}
        for rule_id, by in self.db.execute("SELECT id, decided_by FROM rules WHERE status = 'approved'"):
            if hashlib.sha256(_canonical({"id": rule_id, "by": by}).encode()).hexdigest() not in approvals:
                return {"ok": False, "entries": count, "problem": f"rule {rule_id} is approved without a recorded decision"}
        return {"ok": True, "entries": count}

    # --- events and investigations -------------------------------------------------------------------------------
    def remember_events(self, events: Iterable[dict[str, Any]]) -> int:
        rows = []
        for event in events:
            proc = event.get("process") if isinstance(event.get("process"), dict) else {}
            target = (event.get("file") or {}).get("path") or (event.get("net") or {}).get("dst_ip") or ""
            rows.append((str(event.get("id", ""))[:200], event.get("time"), str(event.get("type", ""))[:40],
                         str(event.get("host", ""))[:120], str(proc.get("image", ""))[:MAX_TEXT], str(target)[:MAX_TEXT]))
        before = self.db.total_changes
        self.db.executemany("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?)", rows)
        added = self.db.total_changes - before
        self._ledger("events", {"count": added})
        self.db.commit()
        return added

    def remember_investigation(self, chain: dict[str, Any]) -> int:
        indicators = sorted({*chain["affected"]["programs_run"], *chain["affected"]["network_peers"],
                             *chain["affected"]["startup_locations"], chain.get("root_program", "")} - {""})
        record = (time.time(), chain["confidence"], chain.get("root_program", ""),
                  _canonical(sorted({f["code"] for f in chain["findings"]})), _canonical(indicators),
                  "; ".join(f["title"] for f in chain["findings"])[:MAX_TEXT])
        cur = self.db.execute("INSERT INTO investigations (created, confidence, root_program, findings, indicators, summary) "
                              "VALUES (?,?,?,?,?,?)", record)
        self._ledger("investigation", record)
        self.db.commit()
        return int(cur.lastrowid)

    def similar_investigations(self, chain: dict[str, Any]) -> list[dict[str, Any]]:
        """Past investigations sharing a program, peer or start-up location with this chain."""
        mine = {*chain["affected"]["programs_run"], *chain["affected"]["network_peers"], *chain["affected"]["startup_locations"]}
        out = []
        for row_id, created, confidence, root, indicators, summary in self.db.execute(
                "SELECT id, created, confidence, root_program, indicators, summary FROM investigations ORDER BY id"):
            shared = mine & set(json.loads(indicators))
            if shared:
                out.append({"id": row_id, "created": created, "confidence": confidence, "root_program": root,
                            "shared": sorted(shared), "summary": summary})
        return out

    # --- rules ---------------------------------------------------------------------------------------------------
    def propose_rule(self, rule: dict[str, Any], source: str = "") -> int:
        if rule.get("kind") not in RULE_KINDS:
            raise ValueError("unknown rule kind")
        text = _canonical(rule)
        if len(text) > MAX_TEXT:
            raise ValueError("rule too large")
        existing = self.db.execute("SELECT id FROM rules WHERE rule = ? AND status != 'rejected'", (text,)).fetchone()
        if existing:
            return int(existing[0])
        cur = self.db.execute("INSERT INTO rules (created, status, rule, source) VALUES (?,?,?,?)", (time.time(), "proposed", text, source[:200]))
        self._ledger("rule.proposed", text)
        self.db.commit()
        return int(cur.lastrowid)

    def decide_rule(self, rule_id: int, approve: bool, by: str) -> None:
        """Only a person decides. A proposed rule never becomes active on its own."""
        if not by.strip():
            raise ValueError("a decision needs the name of the person making it")
        row = self.db.execute("SELECT status FROM rules WHERE id = ?", (rule_id,)).fetchone()
        if not row or row[0] != "proposed":
            raise ValueError("only a proposed rule can be decided")
        status = "approved" if approve else "rejected"
        self.db.execute("UPDATE rules SET status = ?, decided = ?, decided_by = ? WHERE id = ?", (status, time.time(), by[:200], rule_id))
        self._ledger("rule." + status, {"id": rule_id, "by": by[:200]})
        self.db.commit()

    def rules(self, status: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT id, status, rule, source FROM rules" + (" WHERE status = ?" if status else "") + " ORDER BY id"
        return [{"id": i, "status": s, "rule": json.loads(r), "source": src}
                for i, s, r, src in self.db.execute(query, (status,) if status else ())]

    def check(self, event: dict[str, Any], *, program_unknown: bool = False) -> list[dict[str, Any]]:
        """Which approved rules this (normalised or raw) event would break.

        `program_unknown` is for file-integrity observations, which see a change but not the program that made it:
        a write rule limited to certain programs then still matches, and the caller must say the program is unknown."""
        proc = event.get("process") if isinstance(event.get("process"), dict) else {}
        program = str(proc.get("image") or event.get("image") or "")
        name = program.replace("\\", "/").rsplit("/", 1)[-1].lower()
        path = str((event.get("file") or {}).get("path") or event.get("path") or "").replace("\\", "/")
        peer = str((event.get("net") or {}).get("dst_ip") or event.get("peer") or "")
        kind = event.get("type")
        hits = []
        for rule in self.rules("approved"):
            r = rule["rule"]
            if r["kind"] == "deny_write_dir" and kind in {"file_create", "file_write", "file_rename", "file_delete", "file_chmod"} \
                    and path.startswith(r["path_prefix"]) and (not r.get("programs") or program_unknown or name in r["programs"]):
                hits.append(rule)
            elif r["kind"] == "deny_execute_dir" and kind == "process_start" and program.replace("\\", "/").startswith(r["path_prefix"]):
                hits.append(rule)
            elif r["kind"] == "deny_execute_file" and kind == "process_start" and program.replace("\\", "/") == r["path"]:
                hits.append(rule)
            elif r["kind"] == "block_peer" and kind == "net_connect" and peer == r["peer"]:
                hits.append(rule)
        return hits

    # --- recoveries and context ----------------------------------------------------------------------------------
    def remember_recovery(self, plan: dict[str, Any], result: dict[str, Any]) -> None:
        record = (time.time(), plan["plan_id"], int(bool(result["verification"]["ok"])), len(result["results"]),
                  result.get("seconds", 0.0), _canonical([{"path": r["path"], "status": r["status"]} for r in result["results"]])[:MAX_TEXT])
        self.db.execute("INSERT INTO recoveries (created, plan_id, ok, files, seconds, detail) VALUES (?,?,?,?,?,?)", record)
        self._ledger("recovery", record)
        self.db.commit()

    def recoveries(self) -> list[dict[str, Any]]:
        return [{"plan_id": p, "ok": bool(ok), "files": f, "seconds": s}
                for p, ok, f, s in self.db.execute("SELECT plan_id, ok, files, seconds FROM recoveries ORDER BY id")]

    def set_context(self, key: str, value: Any) -> None:
        self.db.execute("INSERT OR REPLACE INTO context VALUES (?,?,?)", (key[:200], _canonical(value)[:MAX_TEXT], time.time()))
        self._ledger("context", {key: value})
        self.db.commit()

    def get_context(self, key: str, default: Any = None) -> Any:
        row = self.db.execute("SELECT value FROM context WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default
