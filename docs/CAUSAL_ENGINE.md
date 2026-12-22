# Causal security and recovery engine

Offline. Connects suspicious activity to the files and resources it touched, explains the chain, restores damaged
files from trusted snapshots only after a person approves, and proposes the smallest restriction that stops a repeat.
No Wazuh, hosted AI, cloud storage or outside threat feed is needed for any of it.

## Parts

| Module | What it does |
|---|---|
| `firstlight_provenance.py` | Builds a graph of processes, files, network peers and alerts from recorded events. Every edge comes from one event's explicit fields (pid/ppid, a written path, an executed image, a script named on an interpreter's command line, a peer). Events without a process stay unattributed. Finds suspicious relationships and groups them into chains with a root, timeline, affected resources, evidence ids and a stated confidence. |
| `file_guard/recovery.py` | Encrypted (AES-256-GCM), authenticated (HMAC-SHA256), chained snapshots with an authenticated high-water mark. Change detection, recovery plans scoped to the files an incident touched, approval tokens bound to one exact plan, quarantine instead of deletion, verification after restore, a hash-chained journal with interrupted-restore recovery, key rotation with reseal. Desktop only (not in the Android copy). |
| `firstlight_prevention.py` | Lists interventions that would cut the chain's suspicious relationships and picks the cheapest set that covers them all. Dropped programs and start-up entries need a lasting action. Output is proposals only. |
| `firstlight_threat_memory.py` | Local SQLite: event fingerprints (no file contents), investigations, rules only a named person can approve, recoveries, device context. Hash-chained ledger and a check that every approved rule has a recorded decision. |
| `firstlight_simulator.py` | Predicts what a shell script would do without running it, by applying its file effects to placeholder entries in a disposable in-memory model (nothing touches disk). Reports deletions, creations, permission changes, persistence, admin needs, destructive and network steps, containment advice, and every line it could not model. Every report is labelled SIMULATED. |
| `satark_causal_recovery.py` | The workflow: investigate, map affected files to a protected folder, plan from the newest trusted snapshot before the first suspicious event, restore only if approved, propose prevention, remember everything. |

## Detection rules (graph-level)

| Code | Relationship | Strength |
|---|---|---|
| `UNTRUSTED_ORIGIN_SHELL` | a document, mail or browser program starts a shell or script host | medium |
| `WRITE_THEN_EXECUTE` | a file is written and later run, where the writer descends from such a program, connected out first, or wrote to a temp or downloads folder | high |
| `PERSISTENCE_WRITE` | a start-up location is changed by something other than a package manager | medium (high from an untrusted origin) |
| `MASS_FILE_CHANGE` | one process tree changes 20 or more files within 120 s (reported once, at the top of the tree) | medium (high if half are renames) |
| `SENSITIVE_READ_THEN_SEND` | two or more credential files read, then an outside connection (programs that own those keys, such as ssh, git and gpg, are excluded) | high |
| `RECOVERY_DESTRUCTION` | a command deletes shadow copies, backups or recovery settings | high |

A chain's confidence is **high** with two or more kinds including a strong one, **medium** with one strong sign or two weaker kinds, and **low** otherwise.

## Privilege separation

The analysis, planner, simulator and memory need no privileges. The only actions that change a machine are the
existing `native.kill_process`, `native.quarantine_file` and `native.block_ip`. They are carried out by the separate
root daemon only after approval on the server (`firstlight_endpoint_policy.py`, `firstlight_response_executor.py`).
The daemon refuses protected processes and checks the PID start time and the file SHA-256.

## Keys and storage

- **Keys:** two 32-byte random keys per key id (one to encrypt, one to authenticate), in a file readable only by its owner. The engine refuses group- or world-readable key files on POSIX. `repr` never shows key material, and nothing logs it.
- **Rotation:** `KeyRing.rotate()`, then `SnapshotStore.reseal()` re-encrypts copies and re-authenticates manifests, state and journal. After that, `retire()` removes the old key.
- **Rollback protection:** a deleted, replayed or altered newer snapshot is reported, and the plan carries the warning.

## Demonstration

`python scripts/demo_causal_recovery.py` (add `--approve` to skip the prompt) runs all ten steps in a disposable
folder. A harmless attacker script runs as a real child process and changes only copies of sample files there. The
demo records the events itself, and they are labelled that way. `tests/test_demo_causal_recovery.py` runs it in CI.

## Evaluation (constructed scenarios)

`python scripts/evaluate_causal_engine.py --seed 7` covers 15 families × 40 scenarios (7 attack and 8 benign
patterns), with unrelated background activity in each. The same author wrote the rules and the scenarios, so these
figures show how the approaches behave on these patterns. **They are not real-world detection rates.** The run
blocks every network connection, so it also proves the engine works offline.

| Detector (seed 7) | Precision | Recall | False-positive rate | Attack events linked |
|---|---|---|---|---|
| Causal engine, alert on high | 1.00 | 0.43 | 0.00 | 1.00 |
| Causal engine, alert on medium or high | 1.00 | 1.00 | 0.00 | 1.00 |
| Causal engine, any chain (low included) | 0.70 | 1.00 | 0.375 | 1.00 |
| Event-by-event rules | 0.67 | 0.86 | 0.375 | 0.52 |
| File-integrity monitoring | 0.46 | 0.71 | 0.75 | 0.55 |

What the families show:
- **Single-event rules** flag the package upgrade (a systemd unit), a user editing `~/.bashrc` and an ssh session. They miss the living-off-the-land download-and-run. Because they don't connect events, they link only about half of each attack's events.
- **File-integrity monitoring** flags every benign scenario that writes files. It misses credential theft and backup deletion (no file change) and cannot say which program did anything.
- **The causal engine at "any chain"** also flags sync tools, `git clone` and a `~/.bashrc` edit (low confidence). Slow ransomware (one file every 10 s) is not seen as a mass change; it was caught here only as medium, through the dropped-program sign.

Measured with real files:
- **Recovery:** 20 of 20 runs restored every attacked file (651 in total) and verified the result. The owner's own later edits were kept in all 20. Median time was 0.6–1.2 s per run on a laptop.
- **Tamper resistance:** 9 of 9 attacks were detected or refused: altered manifest, replayed manifest, deleted newest snapshot, corrupted stored copy, altered state, removed journal line, plan changed after approval, restore without approval, and a rule approved by editing the database.
- **Overhead (single core):** 10,000 events in 1.1 s with a 7.6 MB peak; 100,000 events in 12.8 s with a 76 MB peak. About 8,000 events per second.

## Limits

- The Linux sensor records process starts and exits and outbound connections attributed to their process (`/proc` polling, so processes shorter than one collection interval can be missed). It does not record file reads or which program changed a file: file-integrity changes stay unattributed, and start-up or credential locations among them are listed separately. Windows needs Sysmon (`from_sysmon`).
- The rules are hand-written and the evaluation is constructed. Real performance must be measured on recorded incidents and normal workstation activity before any accuracy is claimed.
- Allow-lists (package managers, credential-owning programs) can be abused by an attacker who runs those programs.
- Snapshot storage holds files up to 64 MB each and 20,000 files per folder. The key file sits on the same machine, so an attacker with the owner's rights can read it.
- The simulator models common POSIX shell commands only. Downloaded or decoded code, and any command it does not know, is reported as not simulated rather than predicted.
- Approved threat-memory rules are checked by the Linux sensor (`satark_native_sensor.py collect --rules <threat memory db>`): an event that breaks one is marked high severity and names the rule, and the rule store is trusted only if its ledger verifies. Nothing is blocked by the rule itself; blocking goes through the approval-gated endpoint actions. There is no kernel-level enforcement (eBPF/fanotify) yet.
