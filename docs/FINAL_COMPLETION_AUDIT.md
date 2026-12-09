# Final completion audit

Branch `integ/firstlight-native-phase2`, code at `de14b668`, based on the native FIRSTLIGHT branch (PR #282, untouched). Nothing was merged, force-pushed or deployed.

## Completed and verified here

- P0: migration quoting, stale CI references, release-gate rewritten for the native design, response privilege/test mismatch.
- P1: event identity v2, DB-enforced idempotency with a concurrency test on PostgreSQL, bounded anchored journal, filesystem reconciliation tool.
- P2: unprivileged agent plus socket-activated `CAP_NET_ADMIN` helper, read-back verification, validated against real nftables in a network namespace.
- Third-party EDR runtime removal with a CI check; active docs reconciled.

## Not done

- P1: key rotation/revocation/membership tests not re-verified; S3 reconciliation.
- P2: systemd host acceptance (BLOCKED); lost-ack/expiry/at-most-once not re-verified; ledger is single-host SQLite.
- P3: no labelled detection corpus or accuracy numbers; worker durability and backup/restore not drilled; sensor health UI not extended.
- P4: all Android work BLOCKED; dataset leakage fix and model re-evaluation not done.
- P5: browser smoke/axe, container builds, dependency/licence audit, secret scan not run; PRs #277-#280 not reviewed or reconciled.

## Honest status

FIRSTLIGHT: not production-ready; core ingestion and response design are implemented and tested, but host acceptance and several gates are open. File Guard: not release-ready. Rough completion against the full brief: about 45% (FIRSTLIGHT core ~65%, File Guard ~10%); this is a judgement, not a measurement.

## Owner actions

1. Review and approve the PR; decide whether to re-author the branch's four commits (author is `Claude`) to your identity.
2. Run the host acceptance runbook on a disposable Linux machine.
3. Provide Android SDK/emulator access or run the File Guard gates and sign the release.
4. Decide handling of PRs #277-#280.
