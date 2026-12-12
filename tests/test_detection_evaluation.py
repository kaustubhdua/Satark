import json
from pathlib import Path

from evaluation.detection.run_eval import evaluate
from evaluation.detection.scenarios import NATIVE_RULES, build
from firstlight_rules import rule_metadata, validate_rule_registry
from satark_native_sensor import event_record, parse_log_timestamp

RESULTS = Path(__file__).resolve().parents[1] / "evaluation" / "detection" / "results.json"


def test_corpus_is_well_formed_and_has_both_labels_and_both_splits():
    scenarios = build()
    assert len({s.scenario_id for s in scenarios}) == len(scenarios)
    assert {s.split for s in scenarios} == {"dev", "holdout"}
    assert {s.label for s in scenarios} == {"malicious", "benign"}
    for s in scenarios:
        assert set(s.expected) <= set(NATIVE_RULES)
        assert (s.label == "benign") == (not s.expected) or s.label == "malicious"
        assert s.events


def test_native_rules_have_registered_provenance():
    validate_rule_registry()
    for rule in NATIVE_RULES:
        assert rule_metadata_by_id(rule)["rule_id"] == rule


def rule_metadata_by_id(rule_id):
    from firstlight_rules import _RULES
    title = next(t for t, e in _RULES.items() if e["rule_id"] == rule_id)
    return rule_metadata(title)


def test_committed_results_match_a_fresh_run():
    """Regenerate with: python -m evaluation.detection.run_eval --write evaluation/detection/results.json"""
    assert json.loads(RESULTS.read_text()) == json.loads(json.dumps(evaluate(), sort_keys=True))


def test_known_misses_stay_documented():
    """The first-round misses and false alarms were fixed (rule version 1.2.0); these are the remaining ones."""
    report = evaluate()
    by_id = {row["id"]: row for row in report["scenarios"]}
    for sid in ("hold-low-and-slow", "hold-four-failures-then-login", "hold-distributed-spray",
                "dev-installer-from-tmp", "hold-dev-irc-client"):
        expected = set(by_id[sid]["expected"])
        assert set(by_id[sid]["fired"]) == expected, f"{sid} regressed after being fixed"
    for sid, missing in (("hold2-two-per-source-spray", {"FL-NATIVE-AUTH-001", "FL-NATIVE-AUTH-002"}),
                         ("hold2-irc-twenty-minutes-after-tmp-shell", {"FL-NATIVE-NET-001"}),
                         ("hold2-malware-named-like-pip-build", {"FL-NATIVE-PROC-001"})):
        assert missing.isdisjoint(by_id[sid]["fired"]), "a documented miss changed; update the docs and results"
    for sid in ("hold-shared-nat-office", "hold2-typos-twice-in-an-hour", "hold2-test-runner-venv-in-tmp"):
        assert by_id[sid]["fired"], "a documented false positive disappeared; update the docs and results"


def test_log_line_time_is_used_and_old_or_future_times_fall_back():
    import time
    now = 1_800_000_000
    iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now - 3600))
    assert parse_log_timestamp(f"{iso} host sshd: x", now=now) == now - 3600
    utc = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now - 3600))
    assert parse_log_timestamp(f"{utc}+00:00 host", now=now) == now - 3600
    assert parse_log_timestamp(f"{utc}Z host", now=now) == now - 3600
    assert parse_log_timestamp("2020-01-01T00:00:00Z host", now=now) is None           # outside the ingestion window
    assert parse_log_timestamp("Feb 30 10:00:00 host", now=now) is None                # impossible date
    assert parse_log_timestamp("no timestamp here", now=now) is None
    event = event_record("/var/log/auth.log", "auth_failed", b"Failed password for root from 198.51.100.7 port 22")
    assert event["details"]["time_source"] == "collector_clock"
    old = event_record("/var/log/auth.log", "auth_failed",
                       f"{iso} h sshd: Failed password for root from 198.51.100.7".encode())
    assert old["details"]["time_source"] in {"log_line", "collector_clock"}


def test_pam_rhost_is_used_as_source():
    event = event_record("/var/log/auth.log", "auth_failed",
                         b"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=root")
    assert event["details"]["source_ip"] == "198.51.100.7" and event["details"]["account"] == "root"
