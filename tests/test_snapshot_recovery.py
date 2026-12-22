import json
import os
import shutil
import time
from pathlib import Path

import pytest

from file_guard.recovery import KeyRing, RecoveryError, SnapshotStore


@pytest.fixture()
def env(tmp_path):
    root = tmp_path / "protected"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "report.txt").write_text("quarterly report v1\n")
    (root / "docs" / "notes.md").write_text("meeting notes\n")
    (root / "config.ini").write_text("[app]\nmode=safe\n")
    keys = KeyRing(tmp_path / "keys.json")
    store = SnapshotStore(tmp_path / "store", keys)
    return root, store, keys, tmp_path


def test_keys_are_private_random_and_never_shown(env):
    root, store, keys, tmp = env
    data = json.loads((tmp / "keys.json").read_text())
    key = data["keys"][keys.active_id]
    assert len(key["mac"]) == 44 and len(key["enc"]) == 44  # 32 random bytes each, base64
    assert key["mac"] not in repr(keys) and key["enc"] not in repr(keys)
    if os.name == "posix":
        assert (tmp / "keys.json").stat().st_mode & 0o077 == 0


def test_snapshots_are_encrypted_at_rest(env):
    root, store, keys, tmp = env
    store.snapshot(root, "known good")
    stored = b"".join(p.read_bytes() for p in (tmp / "store" / "blobs").glob("*/*.bin"))
    assert b"quarterly report" not in stored and b"mode=safe" not in stored


def test_detect_plan_approve_restore_verify(env):
    root, store, keys, tmp = env
    store.snapshot(root, "known good")
    (root / "docs" / "report.txt").write_text("ENCRYPTED GARBAGE")
    (root / "docs" / "notes.md").unlink()
    (root / "README_RECOVER.txt").write_text("pay us")
    (root / "config.ini").write_text("[app]\nmode=changed by owner\n")  # an honest edit not linked to the incident
    plan = store.plan(root, affected=["docs/report.txt", "docs/notes.md", "README_RECOVER.txt"])
    kinds = {a["path"]: a["action"] for a in plan["actions"]}
    assert kinds == {"docs/report.txt": "restore", "docs/notes.md": "restore", "README_RECOVER.txt": "quarantine"}
    assert any(n["path"] == "config.ini" for n in plan["notes"])
    with pytest.raises(RecoveryError):
        store.apply(plan, "not-a-token")
    result = store.apply(plan, store.approve(plan))
    assert result["verification"]["ok"]
    assert (root / "docs" / "report.txt").read_text() == "quarterly report v1\n"
    assert (root / "docs" / "notes.md").read_text() == "meeting notes\n"
    assert not (root / "README_RECOVER.txt").exists()
    assert (root / "config.ini").read_text() == "[app]\nmode=changed by owner\n"  # untouched
    quarantined = Path(result["quarantine"])
    assert (quarantined / "docs" / "report.txt").read_text() == "ENCRYPTED GARBAGE"  # nothing deleted
    assert (quarantined / "README_RECOVER.txt").read_text() == "pay us"
    assert store.journal.verify()["ok"]


def test_a_changed_plan_or_a_file_changed_after_planning_is_refused(env):
    root, store, keys, tmp = env
    store.snapshot(root)
    (root / "docs" / "report.txt").write_text("bad")
    plan = store.plan(root)
    token = store.approve(plan)
    tampered = json.loads(json.dumps(plan))
    tampered["actions"][0]["path"] = "../../etc/passwd"
    with pytest.raises(RecoveryError):
        store.apply(tampered, token)
    (root / "docs" / "report.txt").write_text("changed again after the plan")
    result = store.apply(plan, token)
    assert result["results"][0]["status"] == "skipped"
    assert (root / "docs" / "report.txt").read_text() == "changed again after the plan"


def test_corrupted_copy_falls_back_to_an_older_intact_snapshot(env):
    root, store, keys, tmp = env
    store.snapshot(root, "first")
    (root / "docs" / "notes.md").write_text("meeting notes, edited\n")
    second = store.snapshot(root, "second")
    blob = tmp / "store" / "blobs" / second["files"]["docs/notes.md"]["sha256"][:2] / (second["files"]["docs/notes.md"]["sha256"] + ".bin")
    data = bytearray(blob.read_bytes())
    data[-1] ^= 0xFF
    blob.write_bytes(bytes(data))
    (root / "docs" / "notes.md").write_text("wiped")
    plan = store.plan(root, affected=["docs/notes.md"])
    action = plan["actions"][0]
    assert action["action"] == "restore" and action["from_seq"] == 1 and action["checked"]
    store.apply(plan, store.approve(plan))
    assert (root / "docs" / "notes.md").read_text() == "meeting notes\n"


def test_altered_manifest_is_not_trusted(env):
    root, store, keys, tmp = env
    store.snapshot(root)
    path = tmp / "store" / "manifests" / "00000001.json"
    manifest = json.loads(path.read_text())
    manifest["files"]["docs/report.txt"]["sha256"] = "0" * 64
    path.write_text(json.dumps(manifest))
    points = store.recovery_points()
    assert not points["points"] and "authentication failed" in points["problems"][0]


def test_deleting_newer_snapshots_is_detected_as_possible_rollback(env):
    root, store, keys, tmp = env
    store.snapshot(root, "old")
    (root / "config.ini").write_text("[app]\nmode=patched\n")
    store.snapshot(root, "new")
    (tmp / "store" / "manifests" / "00000002.json").unlink()
    points = store.recovery_points()
    assert points["rollback_suspected"] and len(points["points"]) == 1
    plan = store.plan(root)
    assert plan["rollback_suspected"] and plan["warnings"]


def test_replayed_manifest_under_a_new_number_is_rejected(env):
    root, store, keys, tmp = env
    store.snapshot(root, "old")
    store.snapshot(root, "new")
    shutil.copy(tmp / "store" / "manifests" / "00000001.json", tmp / "store" / "manifests" / "00000003.json")
    problems = store.recovery_points()["problems"]
    assert any("does not match its file name" in p for p in problems)


def test_altered_state_file_is_refused(env):
    root, store, keys, tmp = env
    store.snapshot(root)
    state = json.loads((tmp / "store" / "state.json").read_text())
    state["seq"] = 0
    (tmp / "store" / "state.json").write_text(json.dumps(state))
    with pytest.raises(RecoveryError):
        store.recovery_points()


def test_paths_that_escape_the_folder_are_refused(env):
    root, store, keys, tmp = env
    with pytest.raises(RecoveryError):
        store.plan(root, affected=["../outside.txt"])
    with pytest.raises(RecoveryError):
        store.plan(root, affected=["C:/Windows/system.ini"])


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_are_not_followed_or_restored_through(env):
    root, store, keys, tmp = env
    outside = tmp / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside")
    os.symlink(outside, root / "link")
    manifest = store.snapshot(root)
    assert not any(path.startswith("link") for path in manifest["files"])
    (root / "docs" / "report.txt").unlink()
    shutil.rmtree(root / "docs")
    os.symlink(outside, root / "docs")
    plan = store.plan(root)
    result = store.apply(plan, store.approve(plan))
    assert all(r["status"] in {"refused", "skipped"} for r in result["results"])
    assert (outside / "secret.txt").read_text() == "outside"


def test_journal_detects_edits_and_survives_a_torn_last_line(env):
    root, store, keys, tmp = env
    store.snapshot(root)
    store.snapshot(root)
    assert store.journal.verify() == {"ok": True, "entries": 2}
    lines = (tmp / "store" / "journal.log").read_bytes().splitlines()
    edited = json.loads(lines[0])
    edited["files"] = 999
    (tmp / "store" / "journal.log").write_bytes(json.dumps(edited).encode() + b"\n" + lines[1] + b"\n")
    assert not store.journal.verify()["ok"]
    (tmp / "store" / "journal.log").write_bytes(b"\n".join(lines) + b'\n{"op": "inte')
    assert len(store.journal.entries()) == 2


def test_interrupted_restore_is_reported_and_temp_copy_removed(env):
    root, store, keys, tmp = env
    store.snapshot(root)
    (root / "docs" / "report.txt").write_text("bad")
    plan = store.plan(root)
    store.approve(plan)
    action = plan["actions"][0]
    store.journal.append({"op": "intent", "plan_id": plan["plan_id"], "root": str(root), "action": "restore",
                          "path": action["path"], "sha256": action["sha256"], "replaced": action["current_sha256"]})
    leftover = root / "docs" / ".report.txt.satark-restore"
    leftover.write_text("half")
    report = store.recover_interrupted()
    assert report[0]["state"].startswith("not completed")
    assert not leftover.exists()
    assert (root / "docs" / "report.txt").read_text() == "bad"


def test_key_rotation_reseals_and_old_key_can_be_retired(env):
    root, store, keys, tmp = env
    store.snapshot(root)
    old = keys.active_id
    time.sleep(1.1)
    new = keys.rotate()
    assert new != old
    assert store.recovery_points()["points"], "old snapshots stay readable before resealing"
    counts = store.reseal()
    assert counts["manifests"] == 1 and counts["blobs"] == 3
    keys.retire(old)
    points = store.recovery_points()
    assert points["points"] and not points["problems"]
    assert store.journal.verify()["ok"]
    (root / "config.ini").write_text("bad")
    plan = store.plan(root)
    assert store.apply(plan, store.approve(plan))["verification"]["ok"]


def test_plan_uses_snapshot_from_before_the_incident(env):
    root, store, keys, tmp = env
    store.snapshot(root, "clean")
    incident = time.time() + 0.01
    time.sleep(0.05)
    (root / "config.ini").write_text("[app]\nmode=backdoor\n")
    store.snapshot(root, "taken after the attack")
    plan = store.plan(root, before=incident)
    assert plan["baseline_seq"] == 1
    assert plan["actions"][0]["path"] == "config.ini"
