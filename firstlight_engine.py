"""Evidence-first FIRSTLIGHT investigation engine for SATARK.

Provides deterministic evidence integrity checks, evidence-linked findings,
timeline reconstruction, prioritization and a verifiable local audit chain.
It does not seed sample incidents or propose/execute endpoint response actions.
Live response is a separate, explicitly guarded Wazuh subsystem.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import uuid
from typing import Any

from firstlight_correlation import correlate_indicators
from firstlight_rules import RULE_VERSION, rule_metadata


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_record(record: dict[str, Any]) -> str:
    """Hash a record's canonical JSON representation."""
    return hashlib.sha256(_canonical(record)).hexdigest()


def seal_evidence(event: dict[str, Any]) -> dict[str, Any]:
    """Seal one well-formed event with a stable identity."""
    if not isinstance(event, dict):
        raise ValueError("Evidence event must be an object.")
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("Evidence event must include a non-empty event_id.")
    record = deepcopy(event)
    return {
        "evidence_id": record["event_id"],
        "record": record,
        "sha256": sha256_record(record),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "integrity_status": "verified",
    }


def verify_evidence(item: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(item, dict):
        return {
            "evidence_id": "unknown",
            "expected_sha256": "",
            "actual_sha256": "",
            "valid": False,
            "status": "HASH MISMATCH — POSSIBLE TAMPERING",
        }
    record = item.get("record", {})
    try:
        actual = sha256_record(record)
    except (TypeError, ValueError, RecursionError, UnicodeError, OverflowError):
        actual = ""
    expected = str(item.get("sha256", ""))
    evidence_id = item.get("evidence_id", "unknown")
    # Bind the envelope ID to the hashed record so references cannot be swapped.
    record_id = record.get("event_id") if isinstance(record, dict) else None
    id_matches = bool(record_id) and evidence_id == record_id
    valid = bool(expected) and bool(actual) and actual == expected and id_matches
    return {
        "evidence_id": evidence_id,
        "expected_sha256": expected,
        "actual_sha256": actual,
        "valid": valid,
        "status": "VERIFIED" if valid else "HASH MISMATCH — POSSIBLE TAMPERING",
    }


def prioritize_evidence(evidence: list[dict[str, Any]], now: datetime | None = None) -> list[dict[str, Any]]:
    """Rank evidence for triage using transparent, deterministic heuristics.

    Scores are workflow hints, not calibrated risk probabilities. An integrity
    mismatch raises review urgency but never makes the record trustworthy.
    """
    if not isinstance(evidence, list):
        raise ValueError("Evidence must be a list.")
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime):
        raise ValueError("now must be a datetime when supplied.")
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)

    volatility_terms = {
        "memory": 35, "process": 30, "connection": 28, "session": 26,
        "authentication": 24, "login": 24, "network": 22, "identity": 20,
        "registry": 15, "file": 12, "log": 12,
    }
    relevance_terms = (
        "suspicious", "unusual", "novel", "powershell", "mfa",
        "forwarding", "archive", "lookalike", "credential", "failed",
        "unexpected", "malicious",
    )
    priorities = []
    for item in evidence:
        if not isinstance(item, dict):
            continue
        record = item.get("record", {})
        if not isinstance(record, dict):
            record = {}
        evidence_id = str(item.get("evidence_id", "unknown"))
        kind = str(record.get("kind", "")).lower()
        source = str(record.get("source", "")).lower()
        summary = str(record.get("summary", "")).lower()
        details = record.get("details", {}) if isinstance(record.get("details"), dict) else {}
        searchable = " ".join((kind, source, summary, str(details.get("rule_id", "")), " ".join(str(group) for group in details.get("rule_groups", []) if isinstance(group, (str, int)))))
        integrity = verify_evidence(item)
        reasons = []

        volatility_matches = [(term, points) for term, points in volatility_terms.items()
                              if term in kind or term in source]
        volatility_score = max((points for _, points in volatility_matches), default=8)
        reasons.append(
            f"Volatility: {max((term for term, points in volatility_matches if points == volatility_score), default='general artifact')} "
            f"(+{volatility_score})"
        )

        relevance_score = 20 if any(term in searchable for term in relevance_terms) else 8
        wazuh_level = details.get("rule_level")
        if details.get("provider") == "wazuh-indexer" and isinstance(wazuh_level, (int, str)) and not isinstance(wazuh_level, bool):
            try:
                parsed_level = int(wazuh_level)
            except (TypeError, ValueError):
                parsed_level = -1
            if 0 <= parsed_level <= 16:
                relevance_score = max(relevance_score, 25 if parsed_level >= 12 else 20 if parsed_level >= 10 else 15 if parsed_level >= 7 else 8)
                reasons.append(f"Wazuh source rule level {parsed_level} (vendor severity context, not a probability)")
        reasons.append(f"Investigation relevance heuristic (+{relevance_score})")

        if integrity["valid"]:
            integrity_score = 10
            reasons.append("Stored digest matches (+10)")
            next_step = "Preserve the source snapshot and corroborate with independent logs."
        else:
            integrity_score = 25
            reasons.append("Integrity mismatch or malformed baseline (+25 review urgency)")
            next_step = "Quarantine from trusted conclusions; compare with a protected baseline and re-collect if possible."

        recency_score = 0
        timestamp = record.get("timestamp")
        try:
            observed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
            if observed.tzinfo is None:
                observed = observed.replace(tzinfo=timezone.utc)
            age_minutes = (current - observed.astimezone(timezone.utc)).total_seconds() / 60
            if 0 <= age_minutes <= 15:
                recency_score = 15
            elif 0 <= age_minutes <= 60:
                recency_score = 12
            elif 0 <= age_minutes <= 360:
                recency_score = 8
            elif 0 <= age_minutes <= 1440:
                recency_score = 4
            if recency_score:
                reasons.append(f"Recent source timestamp (+{recency_score})")
        except (TypeError, ValueError, OverflowError):
            pass

        score = min(100, volatility_score + relevance_score + integrity_score + recency_score)
        level = "critical" if score >= 75 else "high" if score >= 55 else "medium" if score >= 35 else "low"
        priorities.append({
            "evidence_id": evidence_id,
            "priority": level,
            "priority_score": score,
            "integrity": integrity["status"],
            "reasons": reasons,
            "recommended_next_step": next_step,
        })

    return sorted(priorities, key=lambda row: (-row["priority_score"], row["evidence_id"]))


def _timeline_sort_key(value: Any) -> datetime:
    """Sort ISO timestamps by instant, treating naive values as UTC."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError, OverflowError):
        return datetime.max.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def make_audit_entry(action: str, actor: str, payload: dict[str, Any], previous_hash: str) -> dict[str, Any]:
    entry = {
        "audit_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "payload": deepcopy(payload),
        "previous_hash": previous_hash,
    }
    entry["entry_hash"] = sha256_record(entry)
    return entry


def verify_audit_chain(entries: list[dict[str, Any]]) -> bool:
    """Return False for malformed or non-canonicalizable audit data."""
    if not isinstance(entries, list):
        return False
    previous = "GENESIS"
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("previous_hash") != previous:
            return False
        without_hash = {key: value for key, value in entry.items() if key != "entry_hash"}
        try:
            actual_hash = sha256_record(without_hash)
        except (TypeError, ValueError, RecursionError, UnicodeError, OverflowError):
            return False
        entry_hash = entry.get("entry_hash")
        if not isinstance(entry_hash, str) or actual_hash != entry_hash:
            return False
        previous = entry_hash
    return True


def append_audit(entries: list[dict[str, Any]], action: str, actor: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Append only to a valid audit chain; never silently extend corrupted history."""
    if not isinstance(entries, list):
        raise ValueError("Audit entries must be a list.")
    if not verify_audit_chain(entries):
        raise ValueError("Cannot append to an invalid audit chain.")
    if not isinstance(action, str) or not action.strip():
        raise ValueError("Audit action must be a non-empty string.")
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("Audit actor must be a non-empty string.")
    if not isinstance(payload, dict):
        raise ValueError("Audit payload must be an object.")
    previous = entries[-1]["entry_hash"] if entries else "GENESIS"
    try:
        entry = make_audit_entry(action, actor, payload, previous)
    except (TypeError, ValueError, RecursionError, UnicodeError, OverflowError) as exc:
        raise ValueError("Audit payload cannot be canonically serialized.") from exc
    return entries + [entry]


_PACKAGE_BUILD_PREFIXES = ("/tmp/pip-", "/var/tmp/pip-", "/tmp/npm-", "/tmp/yarn--", "/tmp/cargo-install")
_PACKAGE_MANAGERS = ("pip", "npm", "yarn", "cargo", "python", "node", "apt", "dpkg", "make", "setuptools")


def investigate_case(case: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic agent workflow; every finding cites evidence IDs."""
    if not isinstance(case, dict):
        raise ValueError("Case must be an object.")
    case_id = case.get("case_id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Case must include a non-empty case_id.")
    if not isinstance(evidence, list):
        raise ValueError("Evidence must be a list.")
    evidence = [item for item in evidence if isinstance(item, dict)]
    valid_ids = [
        str(item.get("evidence_id"))
        for item in evidence
        if item.get("evidence_id") is not None and verify_evidence(item)["valid"]
    ]
    valid_id_set = set(valid_ids)
    findings = []

    def finding(fid: str, title: str, explanation: str, severity: str, refs: list[str], confidence: str) -> None:
        valid_refs = list(dict.fromkeys(ref for ref in refs if ref in valid_id_set))
        findings.append({
            "finding_id": fid,
            "title": title,
            "explanation": explanation,
            "severity": severity,
            "evidence_ids": valid_refs,
            "evidence_available": bool(valid_refs),
            "confidence": confidence if valid_refs else "low",
            "state": "supported" if valid_refs else "unverified",
        })

    # Derive findings from the supplied records rather than assuming demo IDs.
    # These are explainable triage heuristics, not proof of malicious activity.
    valid_records = {
        str(item.get("evidence_id")): item.get("record", {})
        for item in evidence
        if item.get("evidence_id") is not None and verify_evidence(item)["valid"]
        and isinstance(item.get("record"), dict)
    }
    next_finding = 1

    def add_rule_finding(title: str, explanation: str, severity: str, refs: list[str], confidence: str) -> None:
        nonlocal next_finding
        finding(f"F-{next_finding:03d}", title, explanation, severity, refs, confidence)
        findings[-1].update(rule_metadata(title))
        next_finding += 1

    records = [(eid, record) for eid, record in valid_records.items()]
    # IRC (6667) is common legitimate traffic: it alerts only beside a script-capable process
    # running from a temporary directory within fifteen minutes.
    temp_script_times = []
    for _eid, _record in records:
        _details = _record.get("details") if isinstance(_record.get("details"), dict) else {}
        _context = _details.get("details") if _details.get("provider") == "firstlight-native-sensor" and isinstance(_details.get("details"), dict) else _details
        if (str(_record.get("kind", "")).lower() == "process_start"
                and any(term in str(_context.get("process", "")).lower() for term in ("powershell", "wscript", "cscript", "cmd.exe", "bash", "python"))
                and str(_context.get("executable", "")).lower().startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))):
            temp_script_times.append(_timeline_sort_key(_record.get("timestamp")))
    for evidence_id, record in records:
        kind = str(record.get("kind", "")).lower()
        source = str(record.get("source", "")).lower()
        summary = str(record.get("summary", "")).lower()
        details = record.get("details", {})
        details = details if isinstance(details, dict) else {}
        groups = details.get("rule_groups", [])
        groups_text = " ".join(str(group).lower() for group in groups if isinstance(group, (str, int))) if isinstance(groups, list) else ""
        searchable = " ".join((kind, source, summary, str(details.get("rule", "")).lower(), str(details.get("rule_id", "")).lower(), groups_text))
        success = str(details.get("result", "")).lower() in {"success", "successful", "succeeded"}

        raw_wazuh_level = details.get("rule_level")
        if details.get("provider") == "wazuh-indexer" and isinstance(raw_wazuh_level, (int, str)) and not isinstance(raw_wazuh_level, bool):
            try:
                wazuh_level = int(raw_wazuh_level)
            except (TypeError, ValueError):
                wazuh_level = -1
            if 7 <= wazuh_level <= 16:
                severity = "critical" if wazuh_level >= 12 else "high" if wazuh_level >= 10 else "medium"
                add_rule_finding(
                    "Wazuh source detection alert",
                    f"The Wazuh Indexer record carries source rule level {wazuh_level}. This preserves the source detector's severity context; it is not an independently calibrated probability or proof of compromise. Corroborate the underlying event and host context.",
                    severity, [evidence_id], "medium" if wazuh_level >= 10 else "low",
                )
                # Keep vendor severity distinct from the conservative rule severity.
                findings[-1]["source_severity"] = severity
                findings[-1]["source_rule_level"] = wazuh_level

        if (kind in {"authentication", "login", "sign_in"} or "login" in searchable or "sign-in" in searchable) and (
            details.get("novel_source") is True
            or any(term in searchable for term in ("new source", "new browser", "new device", "new location", "unfamiliar"))
        ) and (success or "successful" in searchable):
            add_rule_finding(
                "Unfamiliar successful login",
                "The source record describes a successful login in a new or unfamiliar context. This is an investigation lead, not proof of account compromise.",
                "high", [evidence_id], "medium",
            )

        if any(term in searchable for term in ("forwarding rule", "mailbox rule", "inbox forwarding", "mail forwarding")):
            add_rule_finding(
                "Mailbox forwarding or rule change",
                "The supplied record describes a mailbox forwarding or rule change. Verify the rule owner, destination, and authorization independently.",
                "high", [evidence_id], "medium",
            )

        if any(term in searchable for term in ("mfa", "multi-factor", "authentication settings", "authentication method changed")):
            add_rule_finding(
                "Authentication setting changed",
                "The supplied record describes an authentication-setting change. Verify whether it was authorized and whether recovery methods were affected.",
                "high", [evidence_id], "medium",
            )

        if kind in {"message", "email", "mail"} and any(term in searchable for term in ("lookalike", "urgent", "password", "otp", "credential")):
            add_rule_finding(
                "Social-engineering indicators",
                "The message summary includes urgency, lookalike-domain, or credential-request language. Verify sender and destination independently; wording alone is not proof of phishing.",
                "medium", [evidence_id], "low",
            )

        if kind == "process" and any(term in searchable for term in ("suspicious attachment", "suspicious process", "attachment path")):
            add_rule_finding(
                "Potentially suspicious endpoint activity",
                "The supplied summary describes a potentially suspicious process or attachment path. This workflow does not inspect the actual process or file.",
                "medium", [evidence_id], "low",
            )

        process_context = details.get("details") if details.get("provider") == "firstlight-native-sensor" and isinstance(details.get("details"), dict) else details
        parent = str(process_context.get("parent", "")).lower()
        process = str(process_context.get("process", "")).lower()
        unusual_parent = any(term in parent for term in ("outlook", "winword", "excel", "browser", "email"))
        script_process = any(term in process for term in ("powershell", "wscript", "cscript", "cmd.exe", "bash", "python"))
        executable = str(process_context.get("executable", "")).lower()
        if kind == "network_connection" and details.get("provider") == "firstlight-native-sensor":
            network_context = details.get("details") if isinstance(details.get("details"), dict) else {}
            remote_ip = str(network_context.get("remote_ip", ""))
            try:
                public_destination = ipaddress.ip_address(remote_ip).is_global
            except ValueError:
                public_destination = False
            remote_port = network_context.get("remote_port")
            corroborated = remote_port != 6667 or any(
                abs((_timeline_sort_key(record.get("timestamp")) - moment).total_seconds()) <= 900
                for moment in temp_script_times
            )
            if public_destination and corroborated and remote_port in {1337, 2323, 4444, 5555, 6667, 31337}:
                add_rule_finding(
                    "Outbound connection to a commonly abused service port",
                    "The native Linux sensor observed an outbound connection to a public address on a port sometimes associated with remote-control or botnet services. Port usage alone is not proof of compromise; validate the destination, process owner and business context.",
                    "medium", [evidence_id], "low",
                )
        lineage = process_context.get("lineage") if isinstance(process_context.get("lineage"), list) else []
        ancestry = " ".join([parent] + [str(name).lower() for name in lineage])
        package_build = executable.startswith(_PACKAGE_BUILD_PREFIXES) and (
            not ancestry.strip() or any(manager in ancestry for manager in _PACKAGE_MANAGERS)
        )
        if kind == "process_start" and script_process and not package_build and executable.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            add_rule_finding(
                "Script-capable process launched from a temporary directory",
                "The native Linux sensor observed a script-capable executable running from a temporary or shared-memory directory. This location is unusual but not proof of malicious execution; validate package provenance, owner and process ancestry.",
                "high", [evidence_id], "medium",
            )
        if kind == "process" and (details.get("rule") == "unusual_parent_child" or (unusual_parent and script_process)):
            add_rule_finding(
                "Unusual process ancestry",
                "The source records a script-capable process with a potentially unusual parent or rule match. Correlate with endpoint telemetry before inferring intent.",
                "high", [evidence_id], "medium",
            )

        destination = str(details.get("destination", "")).lower()
        if kind in {"connection", "network"} and (
            "suspicious" in searchable or details.get("disposition") == "suspicious"
            or destination.endswith(".invalid")
        ):
            related = [evidence_id]
            host = details.get("host")
            current_time = _timeline_sort_key(record.get("timestamp"))
            prior_processes = [
                (eid, other) for eid, other in records
                if eid != evidence_id
                and str(other.get("kind", "")).lower() == "process"
                and isinstance(other.get("details"), dict)
                and (not host or other["details"].get("host") == host)
                and _timeline_sort_key(other.get("timestamp")) <= current_time
            ]
            prior_processes.sort(key=lambda pair: _timeline_sort_key(pair[1].get("timestamp")))
            if prior_processes:
                related.insert(0, prior_processes[-1][0])
            add_rule_finding(
                "Potentially suspicious network activity",
                "The record contains a suspicious-destination signal. Any link to earlier process activity is temporal correlation, not proof of causation; verify destination context independently.",
                "medium", related, "low" if len(related) == 1 else "medium",
            )

        path = str(details.get("path", "")).lower()
        if kind in {"file", "filesystem"} and (
            any(term in path for term in (".zip", ".7z", ".rar", ".tar", ".gz"))
            or any(term in searchable for term in ("archive", "staging", "staged"))
            or "temp" in path
        ):
            add_rule_finding(
                "Possible data staging",
                "A file or archive-like artifact may indicate staging. The artifact alone does not establish its contents, purpose, or transfer.",
                "medium", [evidence_id], "low",
            )

        if kind == "session" or "session" in searchable:
            account = details.get("account")
            current_time = _timeline_sort_key(record.get("timestamp"))
            prior_auth = [
                (eid, other) for eid, other in records
                if eid != evidence_id
                and str(other.get("kind", "")).lower() in {"authentication", "login"}
                and isinstance(other.get("details"), dict)
                and (not account or other["details"].get("account") == account)
                and _timeline_sort_key(other.get("timestamp")) <= current_time
            ]
            prior_auth.sort(key=lambda pair: _timeline_sort_key(pair[1].get("timestamp")))
            if prior_auth:
                add_rule_finding(
                    "Follow-on identity session",
                    "A session record follows an authentication event for the same account or an unspecified account. Confirm session provenance before taking action.",
                    "medium", [prior_auth[-1][0], evidence_id], "medium",
                )

    # First-party native Linux authentication detections. These rules operate
    # only on structured source_ip fields supplied by the native sensor; missing
    # source context is not guessed from arbitrary event text.
    native_auth: dict[str, list[tuple[datetime, str, str]]] = {}
    for evidence_id, record in records:
        details = record.get("details") if isinstance(record.get("details"), dict) else {}
        if details.get("provider") != "firstlight-native-sensor":
            continue
        kind = str(record.get("kind", "")).lower()
        event_details = details.get("details") if isinstance(details.get("details"), dict) else {}
        source_ip = event_details.get("source_ip")
        if kind not in {"auth_failed", "auth_success"} or not isinstance(source_ip, str) or not source_ip:
            continue
        observed = _timeline_sort_key(record.get("timestamp"))
        if observed == datetime.max.replace(tzinfo=timezone.utc):
            continue
        native_auth.setdefault(source_ip, []).append((observed, evidence_id, kind, source_ip))

    def window_hit(items, window, threshold, min_sources=1):
        """Largest sliding window (earliest on ties) holding `threshold` failures from enough distinct sources."""
        first = 0
        best = None
        for last, current in enumerate(items):
            while first < last and current[0] - items[first][0] > window:
                first += 1
            if last - first + 1 >= threshold:
                burst = items[first:last + 1]
                if len({item[3] for item in burst}) >= min_sources and (best is None or len(burst) > len(best[0])):
                    best = (burst, current[0])
        return best

    def report_failures(label, burst, burst_end, auth_events, sequence_note):
        add_rule_finding(
            "Repeated failed endpoint authentications",
            f"{sequence_note} on a FIRSTLIGHT native-sensor endpoint. Shared NAT, scanners and mistyped credentials can produce similar patterns; validate the endpoint and source context.",
            "high", [item[1] for item in burst[-20:]], "medium",
        )
        later_success = next((
            item for item in auth_events
            if item[2] == "auth_success" and burst_end <= item[0] <= burst_end + timedelta(minutes=30)
        ), None)
        if later_success:
            add_rule_finding(
                "Successful authentication after a failure burst",
                f"A successful authentication from {later_success[3]} followed the failure pattern for {label} within 30 minutes. This sequence is a triage signal, not proof that credentials were guessed.",
                "critical", [item[1] for item in burst[-5:]] + [later_success[1]], "medium",
            )

    def ipv4_network(address: str):
        parts = address.split(".")
        if len(parts) == 4 and all(part.isdigit() and len(part) <= 3 and int(part) <= 255 for part in parts):
            return ".".join(parts[:3]) + ".0/24"
        return None

    alerted_sources: set[str] = set()
    for source_ip, auth_events in native_auth.items():
        auth_events.sort(key=lambda item: item[0])
        failures = [item for item in auth_events if item[2] == "auth_failed"]
        fast = window_hit(failures, timedelta(minutes=5), 4)
        slow = None if fast else window_hit(failures, timedelta(hours=2), 5)
        hit = fast or slow
        if hit:
            alerted_sources.add(source_ip)
            burst, burst_end = hit
            pattern = (
                f"At least four failed authentication events from source {source_ip} occurred within five minutes"
                if fast else
                f"At least five failed authentication events from source {source_ip} were spread over up to two hours (a slow guessing pattern)"
            )
            report_failures(source_ip, burst, burst_end, auth_events, pattern)

    # Distributed guessing: many sources in one IPv4 /24 each below the per-source threshold.
    networks: dict[str, list] = {}
    for source_ip, auth_events in native_auth.items():
        network = ipv4_network(source_ip)
        if network:
            networks.setdefault(network, []).extend(auth_events)
    for network, auth_events in networks.items():
        members = {item[3] for item in auth_events}
        if len(members) < 3 or members & alerted_sources:
            continue
        auth_events.sort(key=lambda item: item[0])
        failures = [item for item in auth_events if item[2] == "auth_failed"]
        hit = window_hit(failures, timedelta(minutes=5), 10, min_sources=3)
        if hit:
            burst, burst_end = hit
            sources = len({item[3] for item in burst})
            report_failures(network, burst, burst_end, auth_events,
                            f"At least ten failed authentication events from {sources} different sources in {network} occurred within five minutes (distributed guessing)")

    if not findings:
        # Make the absence of a matching heuristic explicit rather than
        # implying the case is safe or inventing a positive finding.
        findings.append({
            "finding_id": "F-001",
            "title": "No rule matched — analyst review required",
            "explanation": "The supplied evidence did not match the current deterministic triage rules. This is not a safety clearance; review the source records and add case-specific checks as needed.",
            "severity": "info",
            "evidence_ids": [],
            "evidence_available": False,
            "confidence": "low",
            "state": "unverified",
            "rule_id": "FL-GENERIC-000",
            "rule_version": RULE_VERSION,
            "rule_source": "FIRSTLIGHT",
            "attack_techniques": [],
            "logic_type": "no_rule_match",
            "rule_limitations": ["No detection rule matched; this is not a clearance that the system or case is safe."],
        })

    timeline = []
    for item in evidence:
        checked = verify_evidence(item)
        record = item.get("record", {})
        record = record if isinstance(record, dict) else {}
        timeline.append({
            "timestamp": record.get("timestamp", ""),
            "event_id": item.get("evidence_id", ""),
            "summary": record.get("summary", "Unknown event"),
            "source": record.get("source", "unknown"),
            "integrity": checked["status"],
            "evidence_ids": [item.get("evidence_id", "")] if checked["valid"] else [],
        })
    timeline.sort(key=lambda event: _timeline_sort_key(event["timestamp"]))

    # Keep limitations tied to the supplied case, not to the demo scenario.
    valid_kinds = {str(record.get("kind", "")).lower() for _, record in records}
    gaps = ["Only supplied artifacts were reviewed; no live endpoint or identity collection was performed."]
    if not ({"memory", "process_snapshot"} & valid_kinds):
        gaps.append("No memory image or live process snapshot is included in the supplied evidence.")
    has_archive = any(
        str(record.get("kind", "")).lower() in {"file", "filesystem"}
        and any(term in str(record.get("summary", "")).lower() for term in ("archive", "staging", "staged"))
        for _, record in records
    )
    if has_archive:
        gaps.append("Archive contents and any successful transfer are not established by these records.")
    if any(str(record.get("kind", "")).lower() in {"connection", "network"} for _, record in records):
        gaps.append("Network destination reputation was not independently verified by this workflow.")

    evidence_priorities = prioritize_evidence(evidence)
    matched_findings = [
        item for item in findings
        if item.get("title") != "No rule matched — analyst review required"
    ]
    referenced_ids = sorted({
        evidence_id
        for item in findings
        for evidence_id in item.get("evidence_ids", [])
    })
    agent_trace = [
        {
            "agent_id": "evidence_integrity",
            "name": "Evidence Integrity Agent",
            "mode": "deterministic",
            "status": "completed",
            "inputs": len(evidence),
            "outputs": len(valid_ids),
            "evidence_ids": list(valid_ids),
            "summary": f"Checked {len(evidence)} supplied records; {len(valid_ids)} matched their sealed hash and identity.",
        },
        {
            "agent_id": "evidence_triage",
            "name": "Evidence Triage Agent",
            "mode": "deterministic",
            "status": "completed",
            "inputs": len(evidence),
            "outputs": len(evidence_priorities),
            "evidence_ids": [item["evidence_id"] for item in evidence_priorities],
            "summary": "Ranked supplied records using transparent volatility, relevance, recency and integrity heuristics; scores are not probabilities.",
        },
        {
            "agent_id": "detection_correlation",
            "name": "Detection & Correlation Agent",
            "mode": "deterministic",
            "status": "completed",
            "inputs": len(valid_records),
            "outputs": len(matched_findings),
            "evidence_ids": referenced_ids,
            "summary": f"Produced {len(matched_findings)} rule-backed investigation lead(s) from integrity-verified records; temporal links do not prove causation.",
        },
        {
            "agent_id": "timeline_reconstruction",
            "name": "Timeline Reconstruction Agent",
            "mode": "deterministic",
            "status": "completed",
            "inputs": len(evidence),
            "outputs": len(timeline),
            "evidence_ids": [item["event_id"] for item in timeline if item.get("evidence_ids")],
            "summary": f"Ordered {len(timeline)} supplied events by source timestamp; records with invalid integrity remain visible but untrusted.",
        },
        {
            "agent_id": "verification",
            "name": "Verification & Gap Agent",
            "mode": "deterministic",
            "status": "completed",
            "inputs": len(findings),
            "outputs": sum(bool(item.get("evidence_ids")) for item in findings),
            "evidence_ids": referenced_ids,
            "summary": f"Checked evidence references and recorded {len(gaps)} explicit evidence gap(s); unsupported claims remain unverified.",
        },
    ]
    return {
        "schema_version": "1.1",
        "case_id": case_id,
        "orchestrator": {
            "status": "completed",
            "mode": "bounded_deterministic",
            "strategy": "Preserve → triage → detect/correlate → reconstruct → verify",
            "agent_count": len(agent_trace),
            "model_agents_enabled": False,
            "note": "Named stages are deterministic workflow agents in this prototype, not independent LLM agents.",
        },
        "agents": agent_trace,
        "agent_trace": agent_trace,
        "findings": findings,
        "correlations": correlate_indicators(records),
        "evidence_priorities": evidence_priorities,
        "timeline": timeline,
        "gaps": gaps,
    }

