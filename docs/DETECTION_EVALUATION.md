# Native detection evaluation

What this is: a repeatable measurement of the four native Linux detection rules (`FL-NATIVE-AUTH-001`, `-AUTH-002`, `-NET-001`, `-PROC-001`) on 23 labelled scenarios. Each scenario is built from raw log lines or observed process/network records, passed through the real collector code (`event_record`) and the real engine (`investigate_case`).

What this is **not**: the scenarios were written by the SATARK maintainers, who also wrote the rules. Labels follow the behaviour being described (intrusion attempt or ordinary activity), not the rule thresholds, and the "holdout" scenarios were written after the rules were frozen, but nobody independent labelled them and none are real-world traffic. The numbers describe rule behaviour on these cases only. **They are not field accuracy and must not be quoted as such.** Independent labelling and real-world data remain NOT TESTED.

Run it: `python -m evaluation.detection.run_eval` (regenerate the committed record with `--write evaluation/detection/results.json`; `tests/test_detection_evaluation.py` fails if the committed record no longer matches a fresh run).

## Measured results (unit: one scenario x one rule)

| Split | Scenarios | TP | FP | FN | TN | Precision | Recall | FPR | FNR |
|---|---|---|---|---|---|---|---|---|---|
| Overall | 23 | 12 | 3 | 6 | 71 | 0.80 | 0.67 | 0.04 | 0.33 |
| Dev (written alongside the rules) | 12 | 6 | 1 | 0 | 41 | 0.86 | 1.00 | 0.02 | 0.00 |
| Holdout (written after the rules were frozen) | 11 | 6 | 2 | 6 | 30 | 0.75 | 0.50 | 0.06 | 0.50 |

Median time from the first malicious event to the last evidence cited by a correct alert: 40.0 s of event time (the engine runs over stored evidence in batches, so wall-clock alert latency depends on the worker schedule and is not measured here).

Dev recall is high by construction: those cases were written while the rules were being developed. The holdout row is the more informative one, and it is still author-labelled.

## Misses and false alarms, by design of the rules

Missed (rule limitations, deliberately documented rather than hidden):
- `hold-low-and-slow`: five guesses 20 minutes apart. The rule needs five failures inside five minutes.
- `hold-four-failures-then-login`: one failure below the threshold.
- `hold-distributed-spray`: two failures from each of ten addresses; detection is per source address.

False alarms:
- `hold-shared-nat-office`: eight failures from one shared address in three minutes.
- `dev-installer-from-tmp`: a package build running from a temporary directory.
- `hold-dev-irc-client`: a user connecting to a public IRC server.

## Defects this work found and fixed

1. Auth-log events were stamped with the collector's clock, not the time written in the log line. Five old failures read in one pass looked like a five-minute burst, and real timing was lost. The collector now reads RFC 3164 and ISO 8601 line times, falls back to the collector clock (recorded as `details.time_source`) when the time is missing, impossible, older than 29 days or in the future, and never produces a batch the API would reject for age.
2. PAM-style failure lines (`authentication failure; ... rhost=<ip>`) carried no source address, so the burst rule could not group them. The source address is now read from `rhost=`. (`dev-pam-style-failures` was a holdout case that missed on its first run; after the fix it is filed under dev, not counted as an untouched holdout.)

## Real log smoke run (no labels, no accuracy claim)

`python -m evaluation.detection.real_log_stress <log> --year <year>` runs the auth rules over an unlabelled syslog file. On the public Loghub OpenSSH sample (2,000 lines, free for research use, not redistributed here) the collector extracted 1,260 authentication events and the burst rule raised 13 alerts in 0.09 s. There are no independent attack labels for that file, so nothing about precision or recall can be concluded from it.
