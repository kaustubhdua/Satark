# Signed intelligence packs

File Guard works fully offline with its built-in signatures and any hash lists the operator imports. Signed packs are the controlled way to update indicator data (SHA-256 hash lists, YARA rules) without a network service: a pack arrives as a directory by file copy, is verified, and only then becomes active.

## Pack format

`manifest.json` (canonical JSON), `manifest.sig` (Ed25519 signature over the manifest bytes, hex), plus the listed files from `{hashes.csv, rules.yar}`. The manifest records `pack_id`, an integer `version`, `publisher`, `key_id`, `created_unix`, `expires_unix`, and the SHA-256 and size of every file. Anything not listed is refused.

## Guarantees (tested in `tests/test_intel_pack.py`)

- Only keys the operator passes as trusted verify; a revoked key id is refused.
- A changed file, extra file, bad signature, expired pack or non-canonical manifest is refused before anything is installed.
- Version rollback protection: a pack must be newer than the installed one. Operator rollback to the previous version is a separate, explicit command.
- Installation builds the lookup database in a staging directory, re-verifies the staged copy and switches one state file atomically; a failed install leaves the current version untouched.
- If the active version is later corrupted or expires, `active()` falls back to the last known good version. The derived `intel.sqlite` is not covered by the signature, so its SHA-256 is pinned at install time and checked on every use.
- No network access. No private key is stored in the repository; test keys are generated at test time.

## Operator workflow

```
python scripts/intel_pack.py keygen  --private ~/keys/publisher.key        # publisher, once; keep the key off the server
python scripts/intel_pack.py build   --source ./feed --out ./pack-7 --private ~/keys/publisher.key --pack-id satark-intel --version 7 --publisher "Your team"
python scripts/intel_pack.py install --root /var/lib/satark/intel --pack ./pack-7 --trusted-key <public-key-hex>
python scripts/intel_pack.py status  --root /var/lib/satark/intel --trusted-key <public-key-hex>
python scripts/intel_pack.py rollback --root /var/lib/satark/intel --trusted-key <public-key-hex>
```

Requires `cryptography` (`requirements-intel-packs.txt`). The Android app keeps its existing explicit hash-import path; packs are for desktop and server installs and are not mirrored into the Android bundle.

## Limits

The pack carries data supplied by whoever signs it; SATARK does not vouch for the quality of the hashes or rules inside. This repository ships no publisher key and no pack feed, so end-to-end use against a real feed has not been exercised.
