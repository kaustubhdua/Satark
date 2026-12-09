#!/usr/bin/env python3
"""Run the labelled scenarios through the real engine and report measured metrics.

Usage: python -m evaluation.detection.run_eval [--write evaluation/detection/results.json]

Unit of measurement: one (scenario, rule) pair. A pair is a true positive when the
rule is expected and fired, a false positive when it fired but was not expected, a
false negative when it was expected and did not fire.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone

from evaluation.detection.scenarios import NATIVE_RULES, Scenario, build
from firstlight_engine import investigate_case, sha256_record

# A fixed clock keeps results independent of when the evaluation is run.
FIXED_NOW = 1_800_000_000


def envelopes(events: list[dict]) -> list[dict]:
    items = []
    for index, event in enumerate(events):
        record = {
            "event_id": f"E-{index:04d}",
            "timestamp": datetime.fromtimestamp(event["observed_at_unix"], timezone.utc).isoformat(),
            "source": "FIRSTLIGHT Native Sensor", "kind": event["event_type"],
            "summary": event.get("raw_excerpt") or event["event_type"], "details": event,
        }
        items.append({"evidence_id": record["event_id"], "record": record, "sha256": sha256_record(record),
                      "collected_at": record["timestamp"], "integrity_status": "verified"})
    return items


def run_scenario(scenario: Scenario) -> dict:
    items = envelopes(scenario.events)
    started = time.perf_counter()
    result = investigate_case({"case_id": scenario.scenario_id, "title": scenario.description}, items)
    elapsed_ms = (time.perf_counter() - started) * 1000
    known = {item["evidence_id"] for item in items}
    stamps = {item["evidence_id"]: item["record"]["timestamp"] for item in items}
    fired: dict[str, dict] = {}
    for finding in result["findings"]:
        rule = finding.get("rule_id")
        if rule not in NATIVE_RULES:
            continue
        assert set(finding["evidence_ids"]) <= known, "finding cites evidence that was not supplied"
        assert finding["evidence_ids"], "finding has no evidence"
        last = max(datetime.fromisoformat(stamps[e]) for e in finding["evidence_ids"])
        fired[rule] = {"evidence_count": len(finding["evidence_ids"]), "last_evidence_time": last.timestamp()}
    delays = {}
    if scenario.attack_start is not None:
        for rule, info in fired.items():
            if rule in scenario.expected:
                delays[rule] = round(info["last_evidence_time"] - scenario.attack_start, 1)
    return {"fired": sorted(fired), "delays_seconds": delays, "elapsed_ms": round(elapsed_ms, 2)}


def ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def metrics(rows: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    for row in rows:
        for rule in NATIVE_RULES:
            expected, fired = rule in row["expected"], rule in row["fired"]
            tp += expected and fired
            fp += fired and not expected
            fn += expected and not fired
            tn += (not expected) and (not fired)
    malicious = [r for r in rows if r["label"] == "malicious"]
    benign = [r for r in rows if r["label"] == "benign"]
    return {
        "scenarios": len(rows), "pairs": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
        "malicious_scenarios_alerted": ratio(sum(bool(set(r["fired"]) & set(r["expected"])) for r in malicious), len(malicious)),
        "benign_scenarios_with_any_alert": ratio(sum(bool(r["fired"]) for r in benign), len(benign)),
    }


def evaluate() -> dict:
    # Scenarios use timestamps relative to a fixed base so the report is reproducible.
    # The collector only accepts log times within 29 days of the real clock, so the
    # base is taken from the real clock but every reported number is relative.
    rows = []
    for scenario in build():
        outcome = run_scenario(scenario)
        rows.append({"id": scenario.scenario_id, "split": scenario.split, "label": scenario.label,
                     "description": scenario.description, "expected": list(scenario.expected), **outcome})
    delays = [d for r in rows for d in r["delays_seconds"].values()]
    return {
        "disclaimer": ("Authored by the SATARK maintainers; not independently labelled and not real-world data. "
                       "Describes rule behaviour on these scenarios only."),
        "rules": list(NATIVE_RULES),
        "overall": metrics(rows),
        "dev": metrics([r for r in rows if r["split"] == "dev"]),
        "holdout": metrics([r for r in rows if r["split"] == "holdout"]),
        "median_detection_delay_seconds": sorted(delays)[len(delays) // 2] if delays else None,
        "scenarios": [{k: v for k, v in r.items() if k != "elapsed_ms"} for r in rows],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write")
    args = parser.parse_args(argv)
    report = evaluate()
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.write:
        open(args.write, "w", encoding="utf-8").write(text)
    print(json.dumps({k: report[k] for k in ("overall", "dev", "holdout", "median_detection_delay_seconds")}, indent=2))
    for row in report["scenarios"]:
        flag = "ok " if set(row["expected"]) == set(row["fired"]) else "DIFF"
        print(f"{flag} {row['id']:34} expected={row['expected']} fired={row['fired']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
