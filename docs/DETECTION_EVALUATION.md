# Native detection evaluation

What this is: a repeatable measurement of the four native Linux detection rules (`FL-NATIVE-AUTH-001`, `-AUTH-002`, `-NET-001`, `-PROC-001`) on 32 labelled scenarios (rule version 1.2.0). Each scenario is built from raw log lines or observed process/network records, passed through the real collector code (`event_record`) and the real engine (`investigate_case`).

What this is **not**: the scenarios were written by the SATARK maintainers, who also wrote the rules. Labels follow the behaviour being described (intrusion attempt or ordinary activity), not the rule thresholds, and the "holdout" scenarios were written after the rules were frozen, but nobody independent labelled them and none are real-world traffic. The numbers describe rule behaviour on these cases only. **They are not field accuracy and must not be quoted as such.** Independent labelling and real-world data remain NOT TESTED.

Run it: `python -m evaluation.detection.run_eval` (regenerate the committed record with `--write evaluation/detection/results.json`; `tests/test_detection_evaluation.py` fails if the committed record no longer matches a fresh run).

## Measured results (unit: one scenario x one rule)

| Split | Scenarios | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---|---|---|---|---|---|---|---|
| Overall | 32 | 23 | 4 | 4 | 97 | 0.85 | 0.85 | 0.04 |
| Dev (used while writing and changing rules) | 17 | 12 | 1 | 0 | 55 | 0.92 | 1.00 | 0.02 |
| Holdout (second round, written after the 1.2.0 rule changes) | 15 | 11 | 3 | 4 | 42 | 0.79 | 0.73 | 0.07 |

Median time from the first malicious event to the last evidence cited by a correct alert: 58.0 s of event time (batch evaluation; wall-clock latency depends on the worker schedule and is not measured).

Dev recall is 1.00 by construction: those cases were used to shape the rules. The second-round holdout is the informative row, and it is still author-labelled and small (15 scenarios), so its ratios move a lot with one case.

## What changed in rule version 1.2.0, and why the old holdout was retired

The first round of scenarios documented three misses and three false alarms. The rules were then changed:

- `FL-NATIVE-AUTH-001` fires on four failures within five minutes (was five), on five failures within two hours (slow guessing), or on ten failures from three or more sources in one IPv4 /24 within five minutes (distributed guessing). `FL-NATIVE-AUTH-002` follows any of these patterns.
- `FL-NATIVE-NET-001` treats IRC (6667) as ordinary traffic unless a script-capable process is running from a temporary directory within fifteen minutes.
- `FL-NATIVE-PROC-001` ignores package-manager build directories (`/tmp/pip-*`, `npm-*`, `yarn--*`, `cargo-install*`) when the process ancestry is unknown or names a package manager.

Because those cases drove the changes, the five touched scenarios (`hold-low-and-slow`, `hold-four-failures-then-login`, `hold-distributed-spray`, `hold-shared-nat-office`, `hold-dev-irc-client`) and `dev-installer-from-tmp` are now filed as dev. A new holdout (`hold2-*`, nine scenarios) was written after the change and before its first run. Python and the browser engine implement the same logic and are checked against one shared parity fixture.

## Remaining misses and false alarms (second-round holdout, left as measured)

Missed:
- `hold2-two-per-source-spray`: two failures from each of four addresses in a /24 (eight in total, below the distributed threshold of ten).
- `hold2-irc-twenty-minutes-after-tmp-shell`: the IRC connection came 20 minutes after the temporary-directory shell, outside the 15-minute corroboration window.
- `hold2-malware-named-like-pip-build`: a shell in `/tmp/pip-evil/` is exempted as a package build because no ancestry was supplied. The exemption is a deliberate trade-off an attacker can imitate; the Linux sensor now reports process lineage, which closes this when it is present.

False alarms:
- `hold-shared-nat-office`: eight failures from one shared office address. Distinguishing this from spraying needs operator knowledge of the address (an allowlist is not implemented).
- `hold2-typos-twice-in-an-hour`: two sets of three mistyped passwords an hour apart count as six failures in two hours for the slow-guessing pattern.
- `hold2-test-runner-venv-in-tmp`: a CI job running python from a virtualenv in /tmp.

## Defects this work found and fixed

1. Auth-log events were stamped with the collector's clock, not the time written in the log line. Five old failures read in one pass looked like a five-minute burst, and real timing was lost. The collector now reads RFC 3164 and ISO 8601 line times, falls back to the collector clock (recorded as `details.time_source`) when the time is missing, impossible, older than 29 days or in the future, and never produces a batch the API would reject for age.
2. PAM-style failure lines (`authentication failure; ... rhost=<ip>`) carried no source address, so the burst rule could not group them. The source address is now read from `rhost=`. (`dev-pam-style-failures` was a holdout case that missed on its first run; after the fix it is filed under dev, not counted as an untouched holdout.)

## Real log smoke run (no labels, no accuracy claim)

`python -m evaluation.detection.real_log_stress <log> --year <year>` runs the auth rules over an unlabelled syslog file. On the public Loghub OpenSSH sample (2,000 lines, free for research use, not redistributed here) the collector extracted 1,260 authentication events and the burst rule raised 13 alerts in 0.09 s. There are no independent attack labels for that file, so nothing about precision or recall can be concluded from it.
