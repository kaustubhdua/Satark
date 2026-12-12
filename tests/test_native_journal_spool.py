"""Bounded spool, compaction and recovery behaviour of the native journal."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import firstlight_native_agent as agent
from satark_native_sensor import (
    append_hash_chain, compact_journal, event_record, parse_auth_log_incremental, read_journal_state, verify_hash_chain, write_json_atomic,
)


def events(n, start=0):
    return [event_record("/var/log/auth.log", "auth_failed", f"Failed password for u{i} from 203.0.113.1".encode(),
                         1_700_000_000 + i, cursor=f"1:1:{i * 100}") for i in range(start, start + n)]


def test_spool_is_bounded_and_rejects_instead_of_dropping(tmp_path):
    journal = tmp_path / "j.jsonl"
    assert append_hash_chain(journal, events(3), max_bytes=100_000) == 3
    size = journal.stat().st_size
    with pytest.raises(ValueError, match="spool is full"):
        append_hash_chain(journal, events(50, 10), max_bytes=size + 10)
    assert journal.stat().st_size == size  # nothing partially written
    assert verify_hash_chain(journal) == (True, 3)


def test_compaction_keeps_unacknowledged_records_and_chain_continuity(tmp_path):
    journal = tmp_path / "j.jsonl"
    append_hash_chain(journal, events(5))
    _, _, _, last = read_journal_state(journal)
    # acknowledge the first three records
    hashes = [json.loads(line)["chain_hash"] for line in journal.read_text().splitlines()]
    assert compact_journal(journal, hashes[2]) == 3
    valid, count, anchor, tail = read_journal_state(journal)
    assert (valid, count, anchor, tail) == (True, 2, hashes[2], last)
    assert append_hash_chain(journal, events(2, 20)) == 2
    assert verify_hash_chain(journal) == (True, 4)
    # compaction is idempotent for an already-compacted point
    assert compact_journal(journal, hashes[2]) == 0


def test_pending_events_resume_from_checkpoint_after_compaction(tmp_path):
    journal, checkpoint = tmp_path / "j.jsonl", tmp_path / "cp.json"
    append_hash_chain(journal, events(6))
    batch, last, _ = agent.pending_events(journal, checkpoint, limit=4)
    assert len(batch) == 4
    checkpoint.write_text(json.dumps({"last_chain_hash": last}))
    compact_journal(journal, last)
    rest, _, _ = agent.pending_events(journal, checkpoint)
    assert [e["event_id"] for e in rest] == [e["event_id"] for e in events(6)[4:]]


def test_compaction_refuses_unknown_ack_tampered_or_symlinked_journals(tmp_path):
    journal = tmp_path / "j.jsonl"
    append_hash_chain(journal, events(3))
    with pytest.raises(ValueError):
        compact_journal(journal, "a" * 64)
    lines = journal.read_text().splitlines()
    tampered = json.loads(lines[1])
    tampered["raw_excerpt"] = "edited"
    lines[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    journal.write_text("\n".join(lines) + "\n")
    assert verify_hash_chain(journal)[0] is False
    with pytest.raises(ValueError):
        append_hash_chain(journal, events(1, 9))
    link = tmp_path / "link.jsonl"
    link.symlink_to(journal)
    assert verify_hash_chain(link)[0] is False


def test_crash_between_temp_write_and_rename_leaves_a_valid_journal(tmp_path, monkeypatch):
    journal = tmp_path / "j.jsonl"
    append_hash_chain(journal, events(4))
    hashes = [json.loads(line)["chain_hash"] for line in journal.read_text().splitlines()]
    before = journal.read_bytes()

    def crash(*a, **k):
        raise OSError("simulated power loss before rename")

    monkeypatch.setattr("satark_native_sensor.os.replace", crash)
    with pytest.raises(OSError):
        compact_journal(journal, hashes[1])
    assert journal.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))
    assert verify_hash_chain(journal) == (True, 4)


def run(log, state_file):
    rows, state = parse_auth_log_incremental(log, state_file)
    write_json_atomic(state_file, state)
    return rows


def test_partial_final_line_is_not_consumed_until_complete(tmp_path):
    log, state = tmp_path / "auth.log", tmp_path / "state.json"
    log.write_bytes(b"Failed password for root from 203.0.113.5 port 22\nFailed password for bob from 203.0.113")
    rows = run(log, state)
    assert len(rows) == 1
    with log.open("ab") as handle:
        handle.write(b".6 port 22\n")
    more = run(log, state)
    assert len(more) == 1 and "bob" in more[0]["raw_excerpt"]
    assert more[0]["event_id"] != rows[0]["event_id"]


def test_truncation_and_rotation_start_a_new_identity_generation(tmp_path):
    log, state = tmp_path / "auth.log", tmp_path / "state.json"
    line = b"Failed password for root from 203.0.113.5 port 22\n"
    log.write_bytes(line)
    first = run(log, state)
    log.write_bytes(b"Accepted password for ann from 198.51.100.2 port 22\n" + line)  # truncate and rewrite
    second = run(log, state)
    assert len(first) == 1 and len(second) == 2
    assert first[0]["event_id"] not in {e["event_id"] for e in second}
    log.rename(tmp_path / "auth.log.1")
    log.write_bytes(line)          # rotation: new inode
    third = run(log, state)
    assert len(third) == 1
    assert third[0]["event_id"] not in {first[0]["event_id"], *(e["event_id"] for e in second)}


def test_repeated_coverage_gap_notices_are_distinct_events(tmp_path):
    log, state = tmp_path / "auth.log", tmp_path / "state.json"
    big = (b"Failed password for root from 203.0.113.5 port 22\n" * 40)
    log.write_bytes(big)
    gap1 = parse_auth_log_incremental(log, state, max_bytes=500)[0][0]
    write_json_atomic(state, parse_auth_log_incremental(log, state, max_bytes=500)[1])
    log.write_bytes(big + big)
    gap2 = parse_auth_log_incremental(log, state, max_bytes=500)[0][0]
    assert gap1["event_type"] == gap2["event_type"] == "sensor_health"
    assert gap1["event_id"] != gap2["event_id"]
