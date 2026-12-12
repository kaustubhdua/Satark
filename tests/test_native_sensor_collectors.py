import tempfile
import unittest
from pathlib import Path

from satark_native_sensor import (
    advance_file_observation,
    classify_auth_line,
    default_watch_paths,
    integrity_events,
    persistence_kind,
    process_events,
    redact_cmdline,
    scan_files,
    scan_processes,
)


def _proc(proc: Path, pid: int, ppid: int, name: str, uid: str, cmdline: bytes, ticks: int = 100):
    item = proc / str(pid)
    item.mkdir(parents=True)
    fields = ["S", str(ppid)] + ["0"] * 17 + [str(ticks)]
    (item / "stat").write_text(f"{pid} ({name}) " + " ".join(fields), encoding="utf-8")
    (item / "status").write_text(f"Name:\t{name}\nUid:\t{uid}\n", encoding="utf-8")
    (item / "cmdline").write_bytes(cmdline)
    (item / "exe").symlink_to("/usr/bin/" + name)


class ProcessLineageTests(unittest.TestCase):
    def test_lineage_command_line_and_effective_root_indicator(self):
        with tempfile.TemporaryDirectory() as td:
            proc = Path(td)
            _proc(proc, 1, 0, "systemd", "0\t0\t0\t0", b"/sbin/init\0")
            _proc(proc, 50, 1, "sshd", "0\t0\t0\t0", b"sshd\0")
            _proc(proc, 60, 50, "bash", "1000\t1000\t1000\t1000", b"-bash\0")
            _proc(proc, 70, 60, "helper", "1000\t0\t0\t1000", b"helper\0--password\0hunter2\0--name=x\0")
            snap = scan_processes(proc)
        record = snap["70:100"]
        self.assertEqual(record["lineage"], ["bash", "sshd", "systemd"])
        self.assertEqual(record["euid"], 0)
        self.assertNotIn("hunter2", record["cmdline"])
        self.assertIn("--name=x", record["cmdline"])
        events = process_events({"1:100": snap["1:100"], "_scan_complete": {"complete": True}}, snap, observed_at=10)
        by_pid = {event["details"]["pid"]: event for event in events if event["event_type"] == "process_start"}
        self.assertEqual(by_pid[70]["details"]["privilege_indicator"], "effective_root_without_root_owner")
        self.assertEqual(by_pid[70]["severity"], "medium")
        self.assertNotIn("privilege_indicator", by_pid[60]["details"])
        self.assertEqual(by_pid[70]["details"]["lineage"][0], "bash")

    def test_redaction_covers_flags_assignments_and_url_credentials(self):
        text = redact_cmdline(b"curl\0-u\0x\0--token\0abc\0API_KEY=zzz\0https://bob:pw@example.com/x\0")
        for secret in ("abc", "zzz", ":pw@"):
            self.assertNotIn(secret, text)
        self.assertIn("https://bob:[REDACTED]@example.com/x", text)
        self.assertLessEqual(len(redact_cmdline(b"a\0" * 5000)), 512)

    def test_tmp_executable_escalation_combines_to_high(self):
        item = {"pid": 5, "ppid": 1, "process_name": "x", "parent_name": "", "executable": "/tmp/x",
                "uid": 1000, "euid": 0, "start_ticks": 1, "cmdline": "", "lineage": []}
        events = process_events({"9:9": {"pid": 9}, "_scan_complete": {"complete": False}},
                                {"5:1": item, "_scan_complete": {"complete": True}}, observed_at=1)
        self.assertEqual(events[0]["severity"], "high")


class PersistenceTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(persistence_kind("/home/a/.ssh/authorized_keys"), "ssh_authorized_keys")
        self.assertEqual(persistence_kind("/etc/cron.d/job"), "scheduled_task")
        self.assertEqual(persistence_kind("/etc/systemd/system/x.service"), "service_definition")
        self.assertEqual(persistence_kind("/etc/sudoers.d/a"), "privilege_policy")
        self.assertEqual(persistence_kind("/etc/ld.so.preload"), "dynamic_loader_preload")
        self.assertIsNone(persistence_kind("/etc/hostname"))

    def test_persistence_change_is_high_and_tagged(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            keys = root / "home/u/.ssh/authorized_keys"
            keys.parent.mkdir(parents=True)
            keys.write_text("ssh-ed25519 AAAA one\n")
            before = scan_files([keys])
            advance_file_observation({}, before)
            keys.write_text("ssh-ed25519 AAAA one\nssh-ed25519 BBBB attacker\n")
            after = scan_files([keys])
            advance_file_observation(before, after)
            events = integrity_events(before, after, observed_at=5)
        self.assertEqual(events[0]["severity"], "high")
        self.assertEqual(events[0]["persistence_kind"], "ssh_authorized_keys")

    def test_default_watch_paths_only_existing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "etc/cron.d").mkdir(parents=True)
            (root / "home/u/.ssh").mkdir(parents=True)
            (root / "home/u/.ssh/authorized_keys").write_text("k")
            paths = {str(p.relative_to(root)) for p in default_watch_paths(root)}
        self.assertEqual(paths, {"etc/cron.d", "home/u/.ssh/authorized_keys"})


class PrivilegeLogTests(unittest.TestCase):
    def test_su_and_root_session_are_privilege_use(self):
        self.assertEqual(classify_auth_line("Dec 1 su[123]: (to root) bob on pts/0"), "privilege_use")
        self.assertEqual(classify_auth_line("pam_unix(su:session): session opened for user root by bob"), "privilege_use")


if __name__ == "__main__":
    unittest.main()
