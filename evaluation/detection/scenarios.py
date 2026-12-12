"""Labelled scenarios for the native-sensor detection rules.

Every scenario is built from raw log lines or observed process/network records and
is run through the real collector code (`event_record`) and the real engine
(`investigate_case`). Labels are written from the *behaviour being described*
(is this an intrusion attempt or ordinary activity?), not from the thresholds in the
rules, so sub-threshold attacks and noisy benign cases are expected to expose misses
and false alarms.

LIMITS: the scenarios are authored by the SATARK maintainers. They are not
independent or real-world labelled data. Metrics computed from them describe rule
behaviour on these cases only and must not be quoted as field accuracy.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from satark_native_sensor import event_record

NATIVE_RULES = ("FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002", "FL-NATIVE-NET-001", "FL-NATIVE-PROC-001")
HOST = "web01"


@dataclass
class Scenario:
    scenario_id: str
    split: str            # "dev" (used while writing rules) or "holdout" (written after rules were frozen)
    label: str            # "malicious" or "benign" (human judgement of the behaviour)
    description: str
    expected: tuple[str, ...]
    events: list = field(default_factory=list)
    attack_start: int | None = None   # unix time of the first malicious event, when label is malicious


def _line(ts: int, text: str) -> tuple[int, bytes]:
    stamp = time.strftime("%b %e %H:%M:%S", time.localtime(ts))
    return ts, f"{stamp} {HOST} sshd[1234]: {text}".encode()


def _auth(kind: str, ts: int, text: str, cursor: str):
    ts_, raw = _line(ts, text)
    return event_record("/var/log/auth.log", kind, raw, cursor=cursor)


def failed(ts, ip, user="root", n=[0]):
    n[0] += 1
    return _auth("auth_failed", ts, f"Failed password for {user} from {ip} port {40000 + n[0]} ssh2", f"c:{n[0]}")


def accepted(ts, ip, user="root", n=[10_000]):
    n[0] += 1
    return _auth("auth_success", ts, f"Accepted password for {user} from {ip} port {50000 + n[0] % 9000} ssh2", f"c:{n[0]}")


def sudo(ts, user, n=[20_000]):
    n[0] += 1
    return _auth("privilege_use", ts, f"sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; COMMAND=/usr/bin/apt update", f"c:{n[0]}")


def session(ts, text, n=[30_000]):
    n[0] += 1
    return _auth("session_change", ts, text, f"c:{n[0]}")


def process(ts, name, executable, n=[40_000]):
    n[0] += 1
    raw = f"{name} {executable}".encode()
    event = event_record(f"process_start:{n[0]}", "process_start", raw, ts, cursor=f"boot:{n[0]}")
    event["details"] = {"process": name, "executable": executable, "pid": 4000 + n[0] % 1000}
    return event


def connection(ts, remote_ip, remote_port, n=[50_000]):
    n[0] += 1
    raw = f"tcp {remote_ip}:{remote_port}".encode()
    event = event_record(f"network:{n[0]}", "network_connection", raw, ts, cursor=f"boot:{n[0]}")
    event["details"] = {"remote_ip": remote_ip, "remote_port": remote_port, "protocol": "tcp"}
    return event


def build(now: int | None = None) -> list[Scenario]:
    base = int(now or time.time()) - 2 * 86400
    S: list[Scenario] = []

    def add(sid, split, label, desc, expected, events, attack_start=None):
        S.append(Scenario(sid, split, label, desc, tuple(expected), events, attack_start))

    A, B, C = "198.51.100.7", "192.0.2.10", "198.51.100.99"
    # ------------------------------------------------------------------ dev
    add("dev-bruteforce-then-login", "dev", "malicious",
        "12 password failures in three minutes, then a successful login from the same address",
        ["FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"],
        [failed(base + i * 15, A) for i in range(12)] + [accepted(base + 200, A)], base)
    add("dev-bruteforce-no-login", "dev", "malicious",
        "20 failures in four minutes, no success", ["FL-NATIVE-AUTH-001"],
        [failed(base + i * 12, A, user=u) for i, u in enumerate(["root", "admin", "test", "oracle"] * 5)], base)
    add("dev-typo-then-login", "dev", "benign",
        "A user mistypes the password three times then logs in", [],
        [failed(base + i * 20, B, "alice") for i in range(3)] + [accepted(base + 90, B, "alice")])
    add("dev-normal-logins", "dev", "benign", "Routine key-based logins during the day", [],
        [accepted(base + i * 3600, B, "alice") for i in range(6)])
    add("dev-admin-sudo", "dev", "benign", "An administrator runs several sudo commands", [],
        [sudo(base + i * 60, "alice") for i in range(8)])
    add("dev-cron-sessions", "dev", "benign", "Hourly cron session open/close pairs", [],
        [session(base + i * 3600, "pam_unix(cron:session): session opened for user root") for i in range(10)])
    add("dev-shell-from-tmp", "dev", "malicious", "A bash process runs from a hidden directory in /tmp", ["FL-NATIVE-PROC-001"],
        [process(base, "bash", "/tmp/.cache/x")], base)
    add("dev-installer-from-tmp", "dev", "benign", "pip builds a package from a temporary directory", [],
        [process(base, "python3", "/tmp/pip-build-abc/setup.py")])
    add("dev-c2-port", "dev", "malicious", "Outbound connection to a public address on port 4444", ["FL-NATIVE-NET-001"],
        [connection(base, "1.1.1.1", 4444)], base)
    add("dev-https-egress", "dev", "benign", "Ordinary outbound HTTPS", [],
        [connection(base + i, "9.9.9.9", 443) for i in range(5)])
    add("dev-internal-4444", "dev", "benign", "Developer connects to an internal service on port 4444", [],
        [connection(base, "10.0.0.5", 4444)])
    # -------------------------------------------------------------- holdout
    # The five scenarios below carry a "hold-" id but are filed under "dev": the rules were
    # changed after they exposed misses and false alarms, so they no longer measure
    # unseen behaviour. The "hold2-" scenarios were written after that change and
    # before they were first run.
    add("hold-low-and-slow", "dev", "malicious",
        "Five guesses spaced 20 minutes apart, then a successful login", ["FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"],
        [failed(base + i * 1200, A) for i in range(5)] + [accepted(base + 5 * 1200 + 30, A)], base)
    add("hold-four-failures-then-login", "dev", "malicious",
        "Four guesses followed by a login; one below the burst threshold", ["FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"],
        [failed(base + i * 10, A) for i in range(4)] + [accepted(base + 60, A)], base)
    add("hold-distributed-spray", "dev", "malicious",
        "Two failures from each of ten addresses, then one of them logs in", ["FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"],
        [failed(base + i * 6 + j, f"198.51.100.{20 + i}") for i in range(10) for j in range(2)]
        + [accepted(base + 80, "198.51.100.25")], base)
    add("hold-shared-nat-office", "dev", "benign",
        "Eight failed logins from an office NAT address in three minutes after a VPN misconfiguration", [],
        [failed(base + i * 20, C, user) for i, user in enumerate(["al", "bo", "cy", "di", "ed", "fa", "gu", "hi"])])
    add("hold-scanner-burst", "holdout", "malicious", "30 failures in one minute from a scanner", ["FL-NATIVE-AUTH-001"],
        [failed(base + i * 2, A) for i in range(30)], base)
    add("hold-failures-spread-over-days", "holdout", "benign",
        "Six failures from one address spread across a day (one per four hours)", [],
        [failed(base + i * 4 * 3600, B, "bob") for i in range(6)])
    add("hold-login-from-other-ip", "holdout", "malicious",
        "A burst from one address; the successful login comes from a different address", ["FL-NATIVE-AUTH-001"],
        [failed(base + i * 10, A) for i in range(8)] + [accepted(base + 120, "198.51.100.50")], base)
    add("hold-login-after-window", "holdout", "malicious",
        "A burst followed by a login 31 minutes later", ["FL-NATIVE-AUTH-001"],
        [failed(base + i * 10, A) for i in range(6)] + [accepted(base + 60 + 31 * 60, A)], base)
    add("hold-ipv6-bruteforce", "holdout", "malicious", "Six failures from an IPv6 address", ["FL-NATIVE-AUTH-001"],
        [failed(base + i * 10, "2001:db8::5") for i in range(6)], base)
    add("hold-irc-and-tmp-python", "holdout", "malicious",
        "A python process runs from /dev/shm and connects to a public IRC port", ["FL-NATIVE-NET-001", "FL-NATIVE-PROC-001"],
        [process(base, "python3", "/dev/shm/m.py"), connection(base + 5, "1.1.1.1", 6667)], base)
    # First run (before the parser read rhost=): missed. The parser was fixed afterwards, so this
    # case no longer counts as an untouched holdout and is filed under "dev".
    add("dev-pam-style-failures", "dev", "malicious",
        "Six PAM 'authentication failure' lines that carry rhost= but no 'from <ip>'", ["FL-NATIVE-AUTH-001"],
        [_auth("auth_failed", base + i * 10,
               f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={A}", f"p:{i}")
         for i in range(6)], base)
    add("hold-dev-irc-client", "dev", "benign", "A user runs an IRC client to a public server on 6667", [],
        [connection(base, "9.9.9.9", 6667)])
    # ------------------------------------------------- second holdout (written after rule changes)
    add("hold2-two-per-source-spray", "holdout", "malicious",
        "Two failures from each of four addresses in one /24 within a minute, then one of them logs in",
        ["FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"],
        [failed(base + i * 6 + j, f"203.0.113.{40 + i}") for i in range(4) for j in range(2)]
        + [accepted(base + 70, "203.0.113.41")], base)
    add("hold2-scanner-invalid-user-noise", "holdout", "benign",
        "Three failed attempts for unknown users from one address", [],
        [failed(base + i * 30, B, user) for i, user in enumerate(["ftp", "git", "pi"])])
    add("hold2-typos-twice-in-an-hour", "holdout", "benign",
        "A user mistypes three times, logs in, and repeats an hour later",
        [],
        [failed(base + i * 10, B, "dana") for i in range(3)] + [accepted(base + 60, B, "dana")]
        + [failed(base + 3600 + i * 10, B, "dana") for i in range(3)] + [accepted(base + 3660, B, "dana")])
    add("hold2-ipv6-bruteforce-then-login", "holdout", "malicious",
        "Six failures from an IPv6 address followed by a login from it",
        ["FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"],
        [failed(base + i * 15, "2001:db8::77") for i in range(6)] + [accepted(base + 150, "2001:db8::77")], base)
    add("hold2-test-runner-venv-in-tmp", "holdout", "benign",
        "A CI job runs python3 from a virtualenv created in /tmp", [],
        [process(base, "python3", "/tmp/venv-ci/bin/python3")])
    add("hold2-public-1337", "holdout", "malicious", "Outbound connection to a public address on port 1337",
        ["FL-NATIVE-NET-001"], [connection(base, "1.1.1.1", 1337)], base)
    add("hold2-irc-twenty-minutes-after-tmp-shell", "holdout", "malicious",
        "A shell runs from /tmp and twenty minutes later connects to a public IRC port",
        ["FL-NATIVE-NET-001", "FL-NATIVE-PROC-001"],
        [process(base, "bash", "/tmp/.k/sh"), connection(base + 1200, "1.1.1.1", 6667)], base)
    add("hold2-malware-named-like-pip-build", "holdout", "malicious",
        "A shell runs from /tmp/pip-evil/ (an attacker choosing a package-manager-looking directory)",
        ["FL-NATIVE-PROC-001"], [process(base, "bash", "/tmp/pip-evil/run")], base)
    add("hold2-slow-two-hour-guessing", "holdout", "malicious",
        "Five failures from one address spaced 30 minutes apart", ["FL-NATIVE-AUTH-001"],
        [failed(base + i * 1800, A) for i in range(5)], base)
    return S
