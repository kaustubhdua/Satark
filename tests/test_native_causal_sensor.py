"""Linux process and network collection feeding the causal graph."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from firstlight_provenance import build_graph, from_native_sensor, reconstruct
from satark_native_sensor import network_connection_events, process_events, scan_network_connections, scan_processes, socket_owners

LINUX = sys.platform.startswith("linux") and Path("/proc/self/fd").is_dir()


def native(event_type, eid, when, details=None, **extra):
    return {"schema": "satark.native-event.v1", "event_id": eid, "observed_at_unix": when, "event_type": event_type,
            "severity": "info", "details": details or {}, **extra}


def test_native_events_build_an_attributed_chain():
    events = [
        native("process_start", "a" * 64, 1_800_000_000, {"pid": 10, "ppid": 1, "executable": "/usr/bin/thunderbird", "cmdline": "thunderbird"}),
        native("process_start", "b" * 64, 1_800_000_005, {"pid": 20, "ppid": 10, "executable": "/usr/bin/bash", "cmdline": "bash -c x"}),
        native("network_connection", "c" * 64, 1_800_000_006, {"pid": 20, "executable": "/usr/bin/bash", "remote_ip": "45.33.32.156", "remote_port": 443}),
        native("process_start", "d" * 64, 1_800_000_007, {"pid": 30, "ppid": 20, "executable": "/tmp/.x/upd", "uid": 1000, "euid": 0,
                                                          "privilege_indicator": "effective_root_without_root_owner"}, severity="high"),
        native("file_modified", "e" * 64, 1_800_000_008, path="/etc/cron.d/upd"),
        native("auth_failed", "f" * 64, 1_800_000_009),
    ]
    raw = from_native_sensor(events)
    result = reconstruct(raw)
    codes = {f["code"] for f in result["findings"]}
    assert {"UNTRUSTED_ORIGIN_SHELL", "ALERT"} <= codes
    graph = build_graph(raw)
    connect = next(e for e in graph.edges if e["relation"] == "connected")
    assert graph.nodes[connect["src"]]["image"] == "/usr/bin/bash"
    assert result["unattributed_notable"][0]["path"] == "/etc/cron.d/upd"


def test_connections_without_an_owner_stay_unattributed():
    raw = from_native_sensor([native("network_connection", "a" * 64, 1_800_000_000, {"remote_ip": "45.33.32.156", "remote_port": 443})])
    assert len(build_graph(raw).unattributed) == 1


@pytest.mark.skipif(os.name == "nt", reason="fake /proc fd links need symlinks")
def test_socket_owner_is_found_from_fd_links(tmp_path):
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "   0: 0100007F:1F90 0100000A:0050 01 00000000:00000000 00:00000000 00000000 1000 0 12345\n", encoding="ascii")
    fd = tmp_path / "4242" / "fd"
    fd.mkdir(parents=True)
    os.symlink("socket:[12345]", fd / "3")
    os.symlink("/dev/null", fd / "0")
    (tmp_path / "4242" / "comm").write_text("curl\n")
    assert socket_owners(tmp_path, {12345}) == {12345: 4242}
    snapshot = scan_network_connections(tmp_path)
    assert snapshot["tcp:12345"]["owner"]["pid"] == 4242
    event = network_connection_events({}, snapshot, observed_at=5)[0]
    assert event["details"]["pid"] == 4242 and event["details"]["process"] == "curl"


@pytest.mark.skipif(not LINUX, reason="live /proc capture needs Linux")
def test_live_capture_links_a_real_connection_to_the_real_process(tmp_path):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(10)
    port = server.getsockname()[1]
    before = scan_processes()
    child = subprocess.Popen([sys.executable, "-c",
                              f"import socket,time;s=socket.create_connection(('127.0.0.1',{port}));time.sleep(30)"])
    try:
        conn, _ = server.accept()
        deadline = time.time() + 10
        while time.time() < deadline:
            processes = scan_processes()
            network = scan_network_connections()
            owned = [r for k, r in network.items() if k != "_scan_complete" and r.get("owner", {}).get("pid") == child.pid]
            if owned and any(r.get("pid") == child.pid for k, r in processes.items() if k != "_scan_complete"):
                break
            time.sleep(0.2)
        events = process_events(before, processes, observed_at=int(time.time())) + \
            network_connection_events({}, network, observed_at=int(time.time()) + 1)
        graph = build_graph(from_native_sensor(events))
        child_nodes = [n for n, v in graph.nodes.items() if v["kind"] == "process" and v.get("pid") == child.pid]
        assert child_nodes, "the child's start was captured"
        assert any(e["relation"] == "connected" and e["src"] in child_nodes for e in graph.edges), \
            "its connection is attributed to it"
        conn.close()
    finally:
        child.kill()
        child.wait()
        server.close()
