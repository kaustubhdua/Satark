import sqlite3

import pytest

from firstlight_prevention import plan, rule_proposals
from firstlight_provenance import build_graph, analyse
from firstlight_threat_memory import ThreatMemory
from tests.test_firstlight_provenance import act, dropper_chain, start, PUBLIC


def chain_and_graph(events):
    graph = build_graph(events)
    result = analyse(graph)
    return graph, result["chains"][0]


def test_smallest_intervention_covers_every_suspicious_relationship():
    graph, chain = chain_and_graph(dropper_chain())
    prevention = plan(graph, chain)
    assert prevention["uncovered"] == []
    kinds = [o["kind"] for o in prevention["chosen"]]
    assert "isolate_host" not in kinds, "isolation is a last resort, never chosen when narrower actions suffice"
    assert prevention["total_cost"] < 10
    for option in prevention["chosen"]:
        assert option["action"] in {"native.kill_process", "native.quarantine_file", "native.block_ip", "rule_proposal"}


def test_only_files_the_chain_wrote_are_quarantined():
    graph, chain = chain_and_graph(dropper_chain())
    prevention = plan(graph, chain)
    quarantined = {o["target"] for o in prevention["chosen"] + prevention["alternatives"] if o["kind"] == "quarantine_file"}
    assert "/bin/bash" not in quarantined and "/usr/bin/thunderbird" not in quarantined, "pre-existing programs are never quarantined"
    assert quarantined == {"/tmp/.x/upd", "/home/a/.config/autostart/upd.desktop"}, "only files the attack itself wrote"
    chosen = {(o["kind"], o["target"]) for o in prevention["chosen"]}
    assert ("quarantine_file", "/tmp/.x/upd") in chosen and ("block_peer", PUBLIC) in chosen
    assert ("quarantine_file", "/home/a/.config/autostart/upd.desktop") in chosen, "a start-up entry needs its own removal"


def test_system_processes_are_never_proposed_for_termination():
    events = [start("s1", 0, 1, 0, "/sbin/init"), start("s2", 1, 2, 1, "/usr/sbin/sshd", "/sbin/init"),
              start("s3", 2, 3, 2, "/bin/bash", "/usr/sbin/sshd"),
              act("s4", 3, "file_write", 3, "/root/.ssh/authorized_keys")]
    graph, chain = chain_and_graph(events)
    prevention = plan(graph, chain)
    killed = {o["program"] for o in prevention["chosen"] + prevention["alternatives"] if o["kind"] == "kill_process_tree"}
    assert not killed & {"/sbin/init", "/usr/sbin/sshd"}


def test_rules_need_a_person_and_tampering_is_detected(tmp_path):
    graph, chain = chain_and_graph(dropper_chain())
    memory = ThreatMemory(tmp_path / "memory.sqlite3")
    proposals = rule_proposals(plan(graph, chain))
    assert proposals
    ids = [memory.propose_rule(rule, source="test") for rule in proposals]
    assert memory.rules("approved") == []
    execute_rule = next(i for i, r in zip(ids, proposals) if r["kind"] in {"deny_execute_file", "deny_execute_dir"})
    with pytest.raises(ValueError):
        memory.decide_rule(execute_rule, True, by="  ")
    memory.decide_rule(execute_rule, True, by="analyst@example.test")
    again = {"id": "x", "type": "process_start", "time": "2026-12-22T00:00:00Z", "process": {"pid": 9, "image": "/tmp/.x/upd"}}
    assert memory.check(again)
    assert memory.verify_ledger()["ok"]
    other = next(i for i in ids if i != execute_rule)
    memory.close()
    raw = sqlite3.connect(tmp_path / "memory.sqlite3")
    raw.execute("UPDATE rules SET status='approved', decided_by='attacker' WHERE id=?", (other,))
    raw.commit()
    raw.close()
    reopened = ThreatMemory(tmp_path / "memory.sqlite3")
    assert not reopened.verify_ledger()["ok"]


def test_investigations_are_recalled_by_shared_indicators(tmp_path):
    graph, chain = chain_and_graph(dropper_chain())
    memory = ThreatMemory(tmp_path / "m.sqlite3")
    memory.remember_events(dropper_chain())
    assert memory.remember_events(dropper_chain()) == 0, "events are stored once"
    memory.remember_investigation(chain)
    similar = memory.similar_investigations(chain)
    assert similar and f"{PUBLIC}:443" in similar[0]["shared"]
    memory.set_context("protected_dirs", ["/home/a/docs"])
    assert memory.get_context("protected_dirs") == ["/home/a/docs"]
    assert memory.verify_ledger()["ok"]
