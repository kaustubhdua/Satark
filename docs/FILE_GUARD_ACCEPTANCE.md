# SATARK File Guard — independent Android acceptance runbook

This runbook is separate from FIRSTLIGHT acceptance. A successful Android build or emulator launch does not certify the hosted FIRSTLIGHT service.

## Supported build matrix

- JDK 17
- Android Gradle Plugin 8.13.2 / Gradle 8.13
- Android SDK Platform 36 / Build Tools 36.0.0
- Chaquopy Python 3.13
- Minimum Android API 24
- Supported ABIs: `arm64-v8a` physical devices and `x86_64` emulators
- CI publishes a debug-signed evaluation APK and an unsigned release APK/AAB. This is not a Play Store-signed release.

## CI acceptance

The Android File Guard workflow:

1. Checks that the Android Python engine matches the desktop File Guard source.
2. Runs Python 3.12 and 3.13 engine, structure, report, dataset and bridge tests.
3. Verifies source-manifest permissions and offline integration boundaries.
4. Builds the debug APK and unsigned release APK/AAB.
5. Inspects the merged manifest and built APK permission table; Internet and broad storage permissions fail the job.
6. Records the debug APK SHA-256 and signing certificate.
7. Installs and launches the exact debug APK on an Android 15 x86_64 emulator.

Record the workflow URL and exact `head_sha`; do not reuse evidence from an earlier build.

## Physical-device acceptance

Run these tests on at least one supported 64-bit ARM device for each Android major version in the supported deployment matrix. Use a disposable test account and non-sensitive sample files.

### Install and lifecycle

- Fresh install from the exact APK artifact; record device model, ABI, Android version, APK SHA-256 and signer.
- Upgrade install over the previous supported build; verify local history and intelligence migration.
- Force-stop, process death during scan, reboot and relaunch; verify no partial scan is reported as completed.
- Uninstall and reinstall; confirm app-private scan data is removed according to Android uninstall semantics.

### File access

- Choose a single file with the system document picker.
- Share one file and multiple files from a browser, file manager, WhatsApp and Telegram.
- Grant a folder tree through the system directory picker; run a bounded folder scan.
- Revoke folder access in Android settings and verify the next scan fails clearly without reading inaccessible content.
- Try a provider that returns unknown size, a provider that disappears during read, a symlink-like document provider entry and a permission-denied URI.
- Confirm private app databases and other apps' private directories are never accessed.

### Parser and resource limits

- Test empty, malformed, truncated and extension-mismatched files.
- Test files just below and above the 64 MiB limit.
- Test a 20-file share and a folder tree exceeding file/depth/byte limits.
- Cancel foreground and background scans; confirm temporary files are removed and partial counters are not published as a completed scan.
- Simulate low storage and low battery; verify bounded failure and WorkManager deferral.

### Offline and privacy

- Install while offline, enable airplane mode, then scan, import the bundled snapshot, inspect history and export a report.
- Verify the installed package has no Internet permission using `adb shell dumpsys package com.satark.mobile`.
- Capture device network traffic during a scan and confirm no scanner upload or analytics request occurs.
- Confirm exported reports contain hashes and metadata only, not original bytes or extracted document text.

### History, reports and accessibility

- Verify the evidence report digest and local audit chain.
- Modify a test copy of the local database and verify tampering is detected; do not describe the local chain as remotely anchored or tamper-proof against a rooted device.
- Test TalkBack, keyboard/switch access where supported, 200% font scaling, landscape, high contrast and minimum touch targets.
- Confirm loading, empty, unsupported, cancelled, permission-denied and storage-error states are understandable.

## Dataset and detection limitations

The Android build packages a checksum-verified EMBER2024 APK hash snapshot; it does not bundle malware binaries. Provenance is pinned to Hugging Face dataset `joyce8/EMBER2024`, revision `8cc201a3d2a1cb2957123eb5ad996d5a3178bbcc`. The dataset card at that exact revision declares Apache-2.0 ([pinned source revision](https://huggingface.co/datasets/joyce8/EMBER2024/tree/8cc201a3d2a1cb2957123eb5ad996d5a3178bbcc)). The downloader records archive SHA-256 and byte-size pins for the APK splits used by the Android snapshot; the unpinned challenge archive is not accepted as a release source. The app packages hash metadata and labels only, not the source APK binaries.

The intelligence database is a historical hash lookup, not a continuously updated threat feed. A hash miss is not a safe verdict. Structural and byte-pattern checks are triage signals, not a certified antivirus engine. The repository does not currently publish independently measured precision, recall, false-positive rate or false-negative rate for the Android app.

The Android app does not bundle native YARA. Desktop-only YARA rules are not an Android capability. Keep the source revision, source archive digest, conversion manifest, CSV part digests, label mapping and import counts with every dataset release. Do not represent synthetic or unlabelled data as real-world malware evaluation.

## Acceptance record

- APK build SHA-256:
- Signing certificate SHA-256:
- GitHub workflow URL and exact commit SHA:
- Device model / ABI / Android version:
- Fresh install and upgrade result:
- SAF / Sharesheet / folder grant and revoke result:
- Offline network observation:
- Parser bounds / cancellation / process-death result:
- History and report verification:
- TalkBack / font scaling / contrast result:
- Dataset source revision, license and checksums:
- Operator and date:

**Release status remains NOT ACCEPTED until physical-device acceptance is recorded.** Dataset source revision, license metadata and archive checksum provenance are recorded above; this does not constitute a detection-accuracy evaluation.
