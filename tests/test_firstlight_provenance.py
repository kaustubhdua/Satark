from firstlight_provenance import build_graph, from_sysmon, reconstruct

PUBLIC = "45.33.32.156"


def t(seconds):
    return f"2026-12-21T10:{seconds // 60:02d}:{seconds % 60:02d}Z"


def start(eid, sec, pid, ppid, image, parent_image="", cmd=""):
    return {"id": eid, "type": "process_start", "time": t(sec), "host": "h1",
            "process": {"pid": pid, "ppid": ppid, "image": image, "cmdline": cmd}, "parent": {"image": parent_image}}


def act(eid, sec, kind, pid, path="", new_path="", peer=""):
    event = {"id": eid, "type": kind, "time": t(sec), "host": "h1", "process": {"pid": pid}}
    if path:
        event["file"] = {"path": path, "new_path": new_path}
    if peer:
        event["net"] = {"dst_ip": peer, "dst_port": 443}
    return event


def codes(result):
    return {f["code"] for f in result["findings"]}


def dropper_chain():
    return [
        start("e1", 0, 100, 1, "/usr/bin/thunderbird", "/sbin/init"),
        start("e2", 5, 200, 100, "/bin/bash", "/usr/bin/thunderbird", "bash -c 'curl ...'"),
        act("e3", 6, "net_connect", 200, peer=PUBLIC),
        act("e4", 7, "file_create", 200, "/tmp/.x/upd"),
        act("e5", 8, "file_chmod", 200, "/tmp/.x/upd"),
        start("e6", 9, 300, 200, "/tmp/.x/upd", "/bin/bash"),
        act("e7", 10, "file_write", 300, "/home/a/.config/autostart/upd.desktop"),
    ]


def test_dropper_chain_is_reconstructed_with_evidence():
    result = reconstruct(dropper_chain())
    assert {"UNTRUSTED_ORIGIN_SHELL", "WRITE_THEN_EXECUTE", "PERSISTENCE_WRITE"} <= codes(result)
    chain = result["chains"][0]
    assert chain["confidence"] == "high"
    assert chain["root_program"] == "/usr/bin/thunderbird"
    assert "/tmp/.x/upd" in chain["affected"]["programs_run"]
    assert "/home/a/.config/autostart/upd.desktop" in chain["affected"]["startup_locations"]
    assert f"{PUBLIC}:443" in chain["affected"]["network_peers"]
    wte = next(f for f in result["findings"] if f["code"] == "WRITE_THEN_EXECUTE")
    assert {"e3", "e4", "e6"} <= set(wte["evidence"])
    assert [row["event_id"] for row in chain["timeline"]] == sorted(row["event_id"] for row in chain["timeline"])


def test_compiler_build_and_run_is_not_flagged():
    events = [
        start("b1", 0, 10, 1, "/bin/bash", "/sbin/init"),
        start("b2", 1, 11, 10, "/usr/bin/cc", "/bin/bash"),
        act("b3", 2, "file_create", 11, "/home/dev/proj/a.out"),
        start("b4", 3, 12, 10, "/home/dev/proj/a.out", "/bin/bash"),
    ]
    assert reconstruct(events)["findings"] == []


def test_package_manager_writing_systemd_units_is_not_flagged():
    events = [
        start("p1", 0, 10, 1, "/usr/bin/apt-get", "/sbin/init"),
        start("p2", 1, 11, 10, "/usr/bin/dpkg", "/usr/bin/apt-get"),
        start("p3", 2, 12, 11, "/bin/sh", "/usr/bin/dpkg", "sh postinst"),
        act("p4", 3, "file_write", 12, "/etc/systemd/system/nginx.service"),
    ]
    assert "PERSISTENCE_WRITE" not in codes(reconstruct(events))


def test_mass_rename_by_one_tree_is_found_once_at_the_top():
    events = [start("m0", 0, 50, 1, "/home/a/Downloads/invoice", "/sbin/init"),
              start("m1", 1, 51, 50, "/home/a/Downloads/invoice", "/home/a/Downloads/invoice")]
    for i in range(30):
        events.append({"id": f"r{i:02d}", "type": "file_rename", "time": t(2 + i), "host": "h1", "process": {"pid": 51},
                       "file": {"path": f"/home/a/docs/f{i}.docx", "new_path": f"/home/a/docs/f{i}.docx.locked"}})
    result = reconstruct(events)
    mass = [f for f in result["findings"] if f["code"] == "MASS_FILE_CHANGE"]
    assert len(mass) == 1 and mass[0]["strength"] == "high"
    assert len(result["chains"][0]["affected"]["files_changed"]) == 60


def test_slow_edits_spread_over_hours_are_not_a_mass_change():
    events = [start("s0", 0, 70, 1, "/usr/bin/libreoffice", "/sbin/init")]
    for i in range(30):
        events.append({"id": f"w{i:02d}", "type": "file_write", "time": f"2026-12-21T{10 + i // 4:02d}:{(i % 4) * 15:02d}:00Z",
                       "host": "h1", "process": {"pid": 70}, "file": {"path": f"/home/a/docs/f{i}.odt"}})
    assert "MASS_FILE_CHANGE" not in codes(reconstruct(events))


def test_credential_reads_then_outside_connection():
    events = [start("c0", 0, 80, 1, "/usr/bin/python3", "/sbin/init"),
              act("c1", 1, "file_read", 80, "/home/a/.ssh/id_ed25519"),
              act("c2", 2, "file_read", 80, "/home/a/.aws/credentials"),
              act("c3", 3, "net_connect", 80, peer=PUBLIC)]
    assert "SENSITIVE_READ_THEN_SEND" in codes(reconstruct(events))
    private = events[:3] + [act("c3", 3, "net_connect", 80, peer="10.0.0.5")]
    assert "SENSITIVE_READ_THEN_SEND" not in codes(reconstruct(private))


def test_pid_reuse_does_not_merge_two_processes():
    events = [start("u1", 0, 500, 1, "/usr/bin/vim", "/sbin/init"),
              {"id": "u2", "type": "process_exit", "time": t(1), "host": "h1", "process": {"pid": 500}},
              start("u3", 2, 500, 1, "/tmp/evil", "/sbin/init"),
              act("u4", 3, "file_write", 500, "/etc/cron.d/evil")]
    graph = build_graph(events)
    writer = next(e["src"] for e in graph.edges if e["relation"] == "wrote")
    assert graph.nodes[writer]["image"] == "/tmp/evil"


def test_events_without_a_process_are_kept_unattributed_not_guessed():
    events = [start("n1", 0, 10, 1, "/bin/bash", "/sbin/init"),
              {"id": "n2", "type": "file_write", "time": t(1), "host": "h1", "file": {"path": "/etc/passwd"}}]
    graph = build_graph(events)
    assert len(graph.unattributed) == 1
    assert not any(e["relation"] == "wrote" for e in graph.edges)


def test_malformed_events_are_rejected():
    bad = [{"id": "x", "type": "file_write", "time": "2026-12-21T10:00:00", "process": {"pid": 1}, "file": {"path": "/a"}},
           {"id": "y", "type": "teleport", "time": t(0)},
           {"id": "", "type": "file_write", "time": t(0), "file": {"path": "/a"}},
           {"id": "z", "type": "process_start", "time": t(0), "process": {"pid": True, "image": "/bin/sh"}}]
    assert build_graph(bad).rejected == 4


def test_backup_destruction_command():
    events = [start("v1", 0, 90, 1, "c:\\windows\\system32\\cmd.exe", "c:\\windows\\explorer.exe"),
              start("v2", 1, 91, 90, "c:\\windows\\system32\\vssadmin.exe", "c:\\windows\\system32\\cmd.exe",
                    "vssadmin.exe Delete Shadows /All /Quiet")]
    assert "RECOVERY_DESTRUCTION" in codes(reconstruct(events))


def test_sysmon_records_map_to_the_same_chain():
    records = [
        {"EventID": 1, "RecordID": 1, "UtcTime": "2026-12-21 10:00:00.000", "ProcessId": 100, "ParentProcessId": 4,
         "Image": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "ParentImage": "C:\\Windows\\explorer.exe"},
        {"EventID": 1, "RecordID": 2, "UtcTime": "2026-12-21 10:00:05.000", "ProcessId": 200, "ParentProcessId": 100,
         "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
         "ParentImage": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "CommandLine": "powershell -nop"},
        {"EventID": 3, "RecordID": 3, "UtcTime": "2026-12-21 10:00:06.000", "ProcessId": 200,
         "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "DestinationIp": PUBLIC, "DestinationPort": 443},
        {"EventID": 11, "RecordID": 4, "UtcTime": "2026-12-21 10:00:07.000", "ProcessId": 200,
         "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
         "TargetFilename": "C:\\Users\\a\\AppData\\Local\\Temp\\upd.exe"},
        {"EventID": 1, "RecordID": 5, "UtcTime": "2026-12-21 10:00:08.000", "ProcessId": 300, "ParentProcessId": 200,
         "Image": "C:\\Users\\a\\AppData\\Local\\Temp\\upd.exe",
         "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
        {"EventID": 999, "RecordID": 6},
    ]
    result = reconstruct(from_sysmon(records))
    assert {"UNTRUSTED_ORIGIN_SHELL", "WRITE_THEN_EXECUTE"} <= codes(result)
    assert result["chains"][0]["confidence"] == "high"


def test_large_input_is_bounded_and_fast():
    import time as clock
    events = [start("L0", 0, 1000, 1, "/usr/bin/rsync", "/sbin/init")]
    for i in range(20000):
        events.append({"id": f"L{i + 1:05d}", "type": "file_write", "time": f"2026-12-21T10:{(i // 60) % 60:02d}:{i % 60:02d}Z",
                       "host": "h1", "process": {"pid": 1000}, "file": {"path": f"/backup/f{i % 5000}"}})
    began = clock.perf_counter()
    reconstruct(events)
    assert clock.perf_counter() - began < 20


def test_script_run_by_an_interpreter_is_linked_only_when_the_graph_knows_the_file():
    events = [start("i1", 0, 10, 1, "/usr/bin/firefox", "/sbin/init"),
              act("i2", 1, "file_create", 10, "/home/a/Downloads/viewer.py"),
              start("i3", 2, 11, 1, "/usr/bin/python3", "/sbin/init", "python3 /home/a/Downloads/viewer.py --open"),
              start("i4", 3, 12, 1, "/usr/bin/python3", "/sbin/init", "python3 /home/a/unknown.py")]
    graph = build_graph(events)
    linked = {graph.nodes[e["src"]]["path"] for e in graph.edges if e["relation"] == "executed_as"}
    assert "/home/a/Downloads/viewer.py" in linked and "/home/a/unknown.py" not in linked
    assert "WRITE_THEN_EXECUTE" in codes(reconstruct(events))


def test_programs_that_own_the_keys_reading_them_is_not_theft():
    events = [start("k0", 0, 80, 1, "/usr/bin/ssh", "/sbin/init", "ssh deploy@server"),
              act("k1", 1, "file_read", 80, "/home/a/.ssh/id_ed25519"),
              act("k2", 1, "file_read", 80, "/home/a/.ssh/known_hosts"),
              act("k3", 2, "net_connect", 80, peer=PUBLIC)]
    assert "SENSITIVE_READ_THEN_SEND" not in codes(reconstruct(events))
