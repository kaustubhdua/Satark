import json
import os
import tempfile
import unittest
from pathlib import Path

from satark_native_sensor import (
    append_hash_chain,
    advance_file_observation,
    classify_auth_line,
    integrity_events,
    load_json,
    main,
    MAX_STATE_BYTES,
    parse_auth_log,
    parse_auth_log_incremental,
    network_connection_events,
    process_events,
    scan_files,
    scan_network_connections,
    scan_processes,
    verify_hash_chain,
    write_json_atomic,
)


class NativeSensorTests(unittest.TestCase):
    def _symlink_or_skip(self, link: Path, target: Path):
        try:
            link.symlink_to(target)
        except OSError as exc:
            if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege is unavailable in this environment")
            raise

    def test_auth_classification_is_bounded_to_security_relevant_patterns(self):
        self.assertEqual(classify_auth_line("Failed password for invalid user guest"), "auth_failed")
        self.assertEqual(classify_auth_line("Accepted publickey for ops"), "auth_success")
        self.assertIsNone(classify_auth_line("system boot completed"))

    def test_auth_log_collects_observed_lines_and_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log = root / "auth.log"
            log.write_text("normal startup\nFailed password for invalid user admin from 198.51.100.23 port 22 ssh2\nAccepted publickey for ops from 198.51.100.23 port 22 ssh2\n")
            events = parse_auth_log(log, max_bytes=1024)
            self.assertEqual([e["event_type"] for e in events], ["auth_failed", "auth_success"])
            self.assertTrue(all(e["evidence_class"] == "observed_local_source" for e in events))
            self.assertEqual(events[0]["details"]["source_ip"], "198.51.100.23")
            self.assertEqual(events[1]["details"]["account"], "ops")
            link = root / "link"
            self._symlink_or_skip(link, log)
            with self.assertRaises(ValueError):
                parse_auth_log(link)

    def test_process_snapshot_emits_distinct_start_and_exit_events(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            item = proc / "101"
            item.mkdir(parents=True)
            stat_fields = ["S", "1"] + ["0"] * 17 + ["12345"]
            (item / "stat").write_text("101 (bash) " + " ".join(stat_fields), encoding="utf-8")
            (item / "status").write_text("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n", encoding="utf-8")
            (item / "exe").symlink_to("/usr/bin/bash")
            current = scan_processes(proc)
            self.assertIn("101:12345", current)
            self.assertEqual(current["101:12345"]["uid"], 1000)
            self.assertEqual(process_events({}, current), [])
            previous = {
                "99:999": {"pid": 99, "ppid": 1, "process_name": "old", "executable": "/usr/bin/old", "uid": 1000},
                "_scan_complete": {"complete": True},
            }
            events = process_events(previous, current, observed_at=100)
            self.assertEqual([event["event_type"] for event in events], ["process_start", "process_end"])
            self.assertNotEqual(events[0]["event_id"], events[1]["event_id"])
            self.assertEqual(events[0]["details"]["process"], "bash")
            incomplete = {"_scan_complete": {"complete": False}}
            self.assertFalse(any(
                event["event_type"] == "process_end"
                for event in process_events(current, incomplete)
            ))

    def test_incremental_auth_log_cursor_avoids_duplicate_reads_and_keeps_partial_lines(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log = root / "auth.log"
            state = root / "auth-state.json"
            log.write_text(
                "Failed password for alice from 192.0.2.10 port 22 ssh2\n"
                "Accepted publickey for bob from 192.0.2.11 port 22 ssh2\n"
                "Failed password for partial",
                encoding="utf-8",
            )
            first, cursor = parse_auth_log_incremental(log, state)
            self.assertEqual([item["event_type"] for item in first], ["auth_failed", "auth_success"])
            self.assertEqual(cursor["offset"], log.stat().st_size - len("Failed password for partial"))
            write_json_atomic(state, cursor)
            second, unchanged = parse_auth_log_incremental(log, state)
            self.assertEqual(second, [])
            self.assertEqual(unchanged, cursor)
            with log.open("a", encoding="utf-8") as handle:
                handle.write(" from 192.0.2.12 port 22 ssh2\n")
            third, next_cursor = parse_auth_log_incremental(log, state)
            self.assertEqual(len(third), 1)
            self.assertEqual(third[0]["event_type"], "auth_failed")
            self.assertGreater(next_cursor["offset"], cursor["offset"])

    def test_network_snapshot_decodes_ipv4_tcp_and_emits_only_new_connections(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "net").mkdir()
            (root / "net" / "tcp").write_text(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
                "   0: 0100007F:1F90 0100000A:0050 01 00000000:00000000 00:00000000 00000000 1000 0 12345\n",
                encoding="ascii",
            )
            first = scan_network_connections(root)
            self.assertIn("tcp:12345", first)
            connection = first["tcp:12345"]
            self.assertEqual(connection["local_ip"], "127.0.0.1")
            self.assertEqual(connection["remote_ip"], "10.0.0.1")
            self.assertEqual(connection["remote_port"], 80)
            events = network_connection_events({}, first, observed_at=123)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event_type"], "network_connection")
            self.assertEqual(network_connection_events(first, first), [])

    def test_file_integrity_detects_add_modify_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            a = root / "a.conf"
            b = root / "b.conf"
            a.write_text("one")
            before = scan_files([a, b])
            a.write_text("two")
            b.write_text("new")
            after = scan_files([a, b])
            advance_file_observation(before, after)
            events = integrity_events(before, after, observed_at=100)
            self.assertEqual({e["event_type"] for e in events}, {"file_modified", "file_added"})
            missing = scan_files([])
            advance_file_observation(after, missing)
            events = integrity_events(after, missing, observed_at=101)
            self.assertTrue(events)
            self.assertTrue(all(e["event_type"] == "file_missing" for e in events))

    def test_recreated_file_observations_have_distinct_stable_event_ids(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            item = root / "policy.conf"
            item.write_text("same content", encoding="utf-8")

            empty = {}
            first = scan_files([item])
            first_epoch, first_generation = advance_file_observation(empty, first)
            first_events = integrity_events(empty, first, observed_at=100)
            self.assertEqual(len(first_events), 1)
            self.assertEqual(first_generation, 1)

            missing = scan_files([])
            advance_file_observation(first, missing)
            missing_events = integrity_events(first, missing, observed_at=101)
            self.assertEqual([event["event_type"] for event in missing_events], ["file_missing"])

            recreated = scan_files([item])
            recreated_epoch, recreated_generation = advance_file_observation(missing, recreated)
            recreated_events = integrity_events(missing, recreated, observed_at=102)
            retry_events = integrity_events(missing, recreated, observed_at=102)

            self.assertEqual(first_epoch, recreated_epoch)
            self.assertEqual(recreated_generation, 3)
            self.assertNotEqual(first_events[0]["event_id"], recreated_events[0]["event_id"])
            self.assertEqual(recreated_events[0]["event_id"], retry_events[0]["event_id"])

    def test_incomplete_file_scan_never_infers_mass_deletion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tracked = root / "config"
            tracked.mkdir()
            item = tracked / "service.conf"
            item.write_text("present", encoding="utf-8")
            previous = scan_files([tracked])
            incomplete = scan_files([root / "missing-mount"])
            advance_file_observation(previous, incomplete)
            self.assertFalse(incomplete["_scan_complete"]["complete"])
            events = integrity_events(previous, incomplete, observed_at=101)
            self.assertFalse(any(event["event_type"] == "file_missing" for event in events))

    def test_hash_chain_detects_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            journal = Path(td) / "events.jsonl"
            append_hash_chain(journal, [{"event_type": "auth_failed", "raw_sha256": "a"}])
            self.assertEqual(verify_hash_chain(journal), (True, 1))
            item = json.loads(journal.read_text().strip())
            item["event_type"] = "auth_success"
            journal.write_text(json.dumps(item) + "\n")
            self.assertEqual(verify_hash_chain(journal), (False, 0))

    def test_verify_refuses_symlinked_journal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target.jsonl"
            append_hash_chain(target, [{"event_type": "auth_failed"}])
            link = root / "events.jsonl"
            self._symlink_or_skip(link, target)
            self.assertEqual(verify_hash_chain(link), (False, 0))

    def test_verify_refuses_broken_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "events.jsonl"
            self._symlink_or_skip(link, Path(td) / "missing.jsonl")
            self.assertEqual(verify_hash_chain(link), (False, 0))

    def test_append_refuses_symlinked_journal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target.jsonl"
            target.write_text("keep me")
            link = root / "events.jsonl"
            self._symlink_or_skip(link, target)
            with self.assertRaises(ValueError):
                append_hash_chain(link, [{"event_type": "auth_failed"}])
            self.assertEqual(target.read_text(), "keep me")

    def test_duplicate_event_appends_are_chain_linked(self):
        with tempfile.TemporaryDirectory() as td:
            journal = Path(td) / "events.jsonl"
            event = {"event_id": "same", "event_type": "auth_failed"}
            self.assertEqual(append_hash_chain(journal, [event, event]), 2)
            self.assertEqual(verify_hash_chain(journal), (True, 2))

    def test_state_loader_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target.json"
            target.write_text('{"safe": true}')
            link = root / "state.json"
            self._symlink_or_skip(link, target)
            with self.assertRaises(ValueError):
                load_json(link)

    def test_state_writer_atomically_replaces_symlink_without_touching_target(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target.json"
            target.write_text('{"owner": "other"}')
            state = root / "state.json"
            self._symlink_or_skip(state, target)
            write_json_atomic(state, {"owner": "satark"})
            self.assertFalse(state.is_symlink())
            self.assertEqual(json.loads(state.read_text()), {"owner": "satark"})
            self.assertEqual(json.loads(target.read_text()), {"owner": "other"})

    def test_scan_files_skips_symlinked_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "real.conf"
            target.write_text("real")
            link = root / "link.conf"
            self._symlink_or_skip(link, target)
            manifest = scan_files([root])
            self.assertIn(str(target), manifest)
            self.assertNotIn(str(link), manifest)

    def test_append_refuses_to_extend_tampered_journal(self):
        with tempfile.TemporaryDirectory() as td:
            journal = Path(td) / "events.jsonl"
            append_hash_chain(journal, [{"event_type": "auth_failed"}])
            item = json.loads(journal.read_text().strip())
            item["event_type"] = "auth_success"
            journal.write_text(json.dumps(item) + "\n")
            with self.assertRaises(ValueError):
                append_hash_chain(journal, [{"event_type": "new_event"}])

    def test_auth_log_rejects_nonpositive_read_limit(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "auth.log"
            path.write_text("Accepted password for alice")
            with self.assertRaises(ValueError):
                parse_auth_log(path, max_bytes=0)

    def test_state_loader_rejects_oversized_state(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_bytes(b" " * (MAX_STATE_BYTES + 1))
            with self.assertRaises(ValueError):
                load_json(path)


    def test_file_scan_refuses_symlinked_state_without_touching_target(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            observed = root / "observed.conf"
            observed.write_text("secure")
            target = root / "target.json"
            target.write_text('{"owner": "other"}')
            state = root / "state.json"
            self._symlink_or_skip(state, target)
            journal = root / "events.jsonl"

            result = main(["file-scan", "--paths", str(observed), "--state", str(state), "--journal", str(journal)])

            self.assertEqual(result, 2)
            self.assertTrue(state.is_symlink())
            self.assertEqual(json.loads(target.read_text()), {"owner": "other"})


if __name__ == "__main__":
    unittest.main()
