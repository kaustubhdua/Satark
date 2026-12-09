""""Versioned metadata for FIRSTLIGHT's deterministic triage rules.

ATT&CK mappings are candidate investigation context, not proof that a technique
occurred. Every rule is a triage heuristic and must be corroborated against source
telemetry before an analyst makes a conclusion or response decision.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import date
import re
from typing import Any

RULE_VERSION = "1.1.0"
RULE_REVIEW_DATE = "2026-12-03"
RULE_AUTHOR = "SATARK maintainers"

# Severity describes triage priority, not confidence or proof of compromise.
_RULES: dict[str, dict[str, Any]] = {
    "Unfamiliar successful login": {
        "rule_id": "FL-IDENTITY-001",
        "description": "Flags a successful login whose context is unfamiliar to the available baseline.",
        "severity": "medium",
        "attack_techniques": ["T1078"],
        "logic_type": "single_event_heuristic",
        "limitations": ["A novel login context is not proof of account compromise."],
        "false_positive_notes": ["Travel, new devices, VPNs, network changes, and incomplete baselines can produce unfamiliar context."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Mailbox forwarding or rule change": {
        "rule_id": "FL-MAIL-001",
        "description": "Flags a mailbox forwarding or rule-change event for authorization review.",
        "severity": "high",
        "attack_techniques": ["T1114.003"],
        "logic_type": "single_event_heuristic",
        "limitations": ["The rule or forwarding destination must be independently checked for authorization."],
        "false_positive_notes": ["Approved mailbox delegation, migrations, and user-configured forwarding can be legitimate."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Authentication setting changed": {
        "rule_id": "FL-IDENTITY-002",
        "description": "Flags a change to an authentication or account-security setting.",
        "severity": "medium",
        "attack_techniques": ["T1098"],
        "logic_type": "single_event_heuristic",
        "limitations": ["The event does not establish whether the change was unauthorized."],
        "false_positive_notes": ["User-initiated security updates and approved administration are common benign causes."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Social-engineering indicators": {
        "rule_id": "FL-PHISH-001",
        "description": "Flags message wording that contains social-engineering indicators.",
        "severity": "medium",
        "attack_techniques": ["T1566"],
        "logic_type": "keyword_heuristic",
        "limitations": ["Message wording alone does not establish phishing or user interaction."],
        "false_positive_notes": ["Security-awareness examples, legitimate urgent notices, and quoted messages may contain similar wording."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Potentially suspicious endpoint activity": {
        "rule_id": "FL-ENDPOINT-001",
        "description": "Flags endpoint activity summaries containing potentially suspicious execution indicators.",
        "severity": "medium",
        "attack_techniques": ["T1204.002"],
        "logic_type": "keyword_heuristic",
        "limitations": ["FIRSTLIGHT has not inspected the underlying file or process in this rule."],
        "false_positive_notes": ["Administrative scripts, software installers, and developer tooling may resemble suspicious activity."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Unusual process ancestry": {
        "rule_id": "FL-ENDPOINT-002",
        "description": "Flags a process parent-child relationship that warrants endpoint corroboration.",
        "severity": "high",
        "attack_techniques": ["T1059"],
        "logic_type": "process_relationship_heuristic",
        "limitations": ["Parent/child process context needs endpoint corroboration; suspicious ancestry can be legitimate."],
        "false_positive_notes": ["Software updaters, shell wrappers, management agents, and automation can create unusual ancestry."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Potentially suspicious network activity": {
        "rule_id": "FL-NETWORK-001",
        "description": "Flags network activity summaries with indicators that merit destination and process review.",
        "severity": "medium",
        "attack_techniques": [],
        "logic_type": "network_indicator_heuristic",
        "limitations": ["Destination reputation is not independently checked; temporal correlation does not prove causation."],
        "false_positive_notes": ["Shared hosting, CDNs, security scanners, and newly provisioned services can appear unusual."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Possible data staging": {
        "rule_id": "FL-DISCOVERY-001",
        "description": "Flags file paths or archive names that may indicate data staging for further investigation.",
        "severity": "high",
        "attack_techniques": ["T1074"],
        "logic_type": "file_path_heuristic",
        "limitations": ["File paths and archive names do not prove collection, staging, or exfiltration."],
        "false_positive_notes": ["Backups, packaging, build artifacts, and ordinary archive workflows can match these patterns."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
    "Repeated failed endpoint authentications": {
        "rule_id": "FL-NATIVE-001",
        "description": "Flags five or more failed authentications from one source address within five minutes on a native-sensor endpoint.",
        "severity": "high",
        "attack_techniques": ["T1110"],
        "logic_type": "windowed_threshold",
        "limitations": ["Needs a structured source address and a parseable log time; slow, distributed or sub-threshold guessing is not detected."],
        "false_positive_notes": ["Shared NAT, vulnerability scanners, monitoring probes and mistyped credentials can exceed the threshold."],
        "test_fixture_refs": ["evaluation/detection/scenarios.py", "tests/test_detection_evaluation.py"],
    },
    "Successful authentication after a failure burst": {
        "rule_id": "FL-NATIVE-002",
        "description": "Correlates a successful authentication from the same source within 30 minutes after a five-failure burst.",
        "severity": "critical",
        "attack_techniques": ["T1110", "T1078"],
        "logic_type": "temporal_correlation",
        "limitations": ["Does not prove credentials were guessed; a legitimate user behind the same address can produce the sequence."],
        "false_positive_notes": ["A user who mistypes repeatedly and then succeeds from a shared address matches this sequence."],
        "test_fixture_refs": ["evaluation/detection/scenarios.py", "tests/test_detection_evaluation.py"],
    },
    "Outbound connection to a commonly abused service port": {
        "rule_id": "FL-NATIVE-003",
        "description": "Flags an observed outbound connection to a public address on a port often used by remote-control tooling.",
        "severity": "medium",
        "attack_techniques": ["T1571"],
        "logic_type": "network_indicator_heuristic",
        "limitations": ["Port number alone is weak evidence; destination reputation and the owning process are not checked."],
        "false_positive_notes": ["IRC clients, development servers and lab tooling legitimately use these ports."],
        "test_fixture_refs": ["evaluation/detection/scenarios.py", "tests/test_detection_evaluation.py"],
    },
    "Script-capable process launched from a temporary directory": {
        "rule_id": "FL-NATIVE-004",
        "description": "Flags a script-capable executable running from /tmp, /var/tmp or /dev/shm.",
        "severity": "high",
        "attack_techniques": ["T1059", "T1036"],
        "logic_type": "process_path_heuristic",
        "limitations": ["Only the executable path and process name are examined; command-line and ancestry are not collected."],
        "false_positive_notes": ["Installers, CI jobs and package build scripts commonly run from temporary directories."],
        "test_fixture_refs": ["evaluation/detection/scenarios.py", "tests/test_detection_evaluation.py"],
    },
    "Follow-on identity session": {
        "rule_id": "FL-IDENTITY-003",
        "description": "Correlates a session event with a preceding authentication event for analyst review.",
        "severity": "info",
        "attack_techniques": ["T1078"],
        "logic_type": "temporal_correlation",
        "limitations": ["A session following authentication is expected in normal activity; verify account and session provenance."],
        "false_positive_notes": ["Normal application sessions and token refresh activity commonly follow authentication."],
        "test_fixture_refs": ["tests/test_firstlight_rules.py"],
    },
}

_RULES_BY_ID = {entry["rule_id"]: title for title, entry in _RULES.items()}


def rule_metadata(title: str) -> dict[str, Any]:
    """Return a defensive copy of complete, versioned metadata for a known rule."""
    entry = _RULES.get(title)
    if entry is None:
        return {
            "rule_id": "FL-UNMAPPED-000",
            "rule_version": RULE_VERSION,
            "rule_source": "FIRSTLIGHT",
            "rule_author": RULE_AUTHOR,
            "rule_review_date": RULE_REVIEW_DATE,
            "attack_techniques": [],
            "logic_type": "unmapped",
            "rule_limitations": ["No versioned rule metadata is registered for this finding."],
            "false_positive_notes": ["Unmapped findings require analyst review; no precision claim is available."],
            "test_fixture_refs": [],
        }
    return {
        **deepcopy(entry),
        "rule_version": RULE_VERSION,
        "rule_source": "FIRSTLIGHT",
        "rule_author": RULE_AUTHOR,
        "rule_review_date": RULE_REVIEW_DATE,
        "rule_limitations": list(entry["limitations"]),
        "false_positive_notes": list(entry["false_positive_notes"]),
        "test_fixture_refs": list(entry["test_fixture_refs"]),
    }


def validate_rule_registry() -> None:
    """Raise if rule identifiers or metadata are incomplete or malformed."""
    if len(_RULES_BY_ID) != len(_RULES):
        raise ValueError("FIRSTLIGHT rule IDs must be unique")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", RULE_REVIEW_DATE):
        raise ValueError("Rule review date must be ISO-8601")
    date.fromisoformat(RULE_REVIEW_DATE)
    allowed_severities = {"info", "low", "medium", "high", "critical"}
    required_fields = {"description", "severity", "logic_type", "limitations", "false_positive_notes", "test_fixture_refs"}
    for title, entry in _RULES.items():
        if not title or not re.fullmatch(r"FL-[A-Z]+-\d{3}", entry["rule_id"]):
            raise ValueError(f"Invalid FIRSTLIGHT rule entry: {title!r}")
        if not required_fields.issubset(entry):
            raise ValueError(f"Incomplete FIRSTLIGHT rule metadata: {title!r}")
        if entry["severity"] not in allowed_severities:
            raise ValueError(f"Invalid severity for FIRSTLIGHT rule: {title!r}")
        if not entry["description"].strip() or not entry["limitations"] or not entry["false_positive_notes"]:
            raise ValueError(f"Missing explanation or limitations for FIRSTLIGHT rule: {title!r}")
        for technique in entry["attack_techniques"]:
            if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique):
                raise ValueError(f"Invalid ATT&CK technique ID: {technique}")
