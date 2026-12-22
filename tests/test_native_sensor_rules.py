import sqlite3

from firstlight_threat_memory import ThreatMemory
from satark_native_sensor import apply_approved_rules


def native(event_type, details=None, **extra):
    return {"schema": "satark.native-event.v1", "event_type": event_type, "severity": "info", "details": details or {}, **extra}


def memory_with_rules(path):
    memory = ThreatMemory(path)
    ids = [memory.propose_rule({"kind": "deny_execute_file", "path": "/tmp/.x/upd"}),
           memory.propose_rule({"kind": "block_peer", "peer": "45.33.32.156"}),
           memory.propose_rule({"kind": "deny_write_dir", "path_prefix": "/home/a/.config/autostart/", "programs": ["upd"]}),
           memory.propose_rule({"kind": "deny_execute_dir", "path_prefix": "/dev/shm/"})]
    for rule_id in ids[:3]:
        memory.decide_rule(rule_id, True, by="analyst@example.test")
    memory.close()
    return ids


def test_events_breaking_approved_rules_are_marked_high(tmp_path):
    db = tmp_path / "memory.sqlite3"
    memory_with_rules(db)
    events = [native("process_start", {"pid": 5, "executable": "/tmp/.x/upd"}),
              native("network_connection", {"pid": 5, "remote_ip": "45.33.32.156", "remote_port": 443}),
              native("file_added", path="/home/a/.config/autostart/upd.desktop"),
              native("process_start", {"pid": 6, "executable": "/dev/shm/x"}),  # rule only proposed: no effect
              native("process_start", {"pid": 7, "executable": "/usr/bin/vim"})]
    report = apply_approved_rules(events, db)
    assert report == {"rules": "checked", "approved": 3, "matched": 3}
    assert [e["severity"] for e in events] == ["high", "high", "high", "info", "info"]
    assert events[0]["details"]["rule_matches"][0]["kind"] == "deny_execute_file"
    assert "do not see which program" in events[2]["details"]["rule_note"]


def test_rules_from_a_tampered_store_are_ignored(tmp_path):
    db = tmp_path / "memory.sqlite3"
    ids = memory_with_rules(db)
    raw = sqlite3.connect(db)
    raw.execute("UPDATE rules SET status='approved', decided_by='attacker' WHERE id=?", (ids[3],))
    raw.commit()
    raw.close()
    events = [native("process_start", {"pid": 5, "executable": "/tmp/.x/upd"})]
    report = apply_approved_rules(events, db)
    assert report["rules"] == "ignored" and "without a recorded decision" in report["reason"]
    assert events[0]["severity"] == "info"
