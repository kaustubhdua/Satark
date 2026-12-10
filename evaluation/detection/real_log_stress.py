#!/usr/bin/env python3
"""Run the native auth rules over a real, unlabelled syslog file and report volume.

There are no independent attack labels for such logs, so this reports alert counts
and processing time only. It makes no precision or recall claim.

Example public input (Loghub OpenSSH sample, free for research use, not redistributed here):
  https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import datetime

from evaluation.detection.run_eval import envelopes
from firstlight_engine import investigate_case
from satark_native_sensor import classify_auth_line, event_record, parse_log_timestamp


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("log")
    parser.add_argument("--year", type=int, required=True, help="year the log was written (syslog lines carry none)")
    args = parser.parse_args(argv)
    events, skipped = [], 0
    for index, line in enumerate(open(args.log, encoding="utf-8", errors="replace")):
        line = line.rstrip("\n")
        kind = classify_auth_line(line)
        if not kind:
            continue
        # Interpret the timestamp relative to the day after the last line's date so the
        # collector's recency window does not discard an archived log.
        stamp = parse_log_timestamp(line, now=datetime(args.year, 12, 31, 23, 59).timestamp())
        if stamp is None:
            skipped += 1
            continue
        events.append(event_record("/var/log/auth.log", kind, line.encode(), stamp, cursor=f"l:{index}"))
    started = time.perf_counter()
    result = investigate_case({"case_id": "real-log", "title": "real log"}, envelopes(events))
    elapsed = time.perf_counter() - started
    by_rule = Counter(f.get("rule_id") for f in result["findings"])
    print(json.dumps({"auth_events": len(events), "lines_without_usable_time": skipped,
                      "findings_by_rule": dict(by_rule), "engine_seconds": round(elapsed, 2)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
