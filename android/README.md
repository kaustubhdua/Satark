# SATARK File Guard — Android app

SATARK is an Android-first, Python-based, offline-first file security application. Jetpack Compose owns the native interface, Kotlin handles Android platform integration and lifecycle-bound actions, and the inspection and local intelligence engine runs in Python via Chaquopy.

## Product guarantees

- No Supabase runtime, Internet permission, cloud API, hosted AI, telemetry upload or remote hash lookup in the Android app.
- Files are inspected locally using streaming SHA-256, bounded format signatures, PE/ELF/DEX header-structure checks, extension consistency, conservative byte-pattern checks and an explicitly imported historical hash snapshot. Android scans use a bounded temporary file and a Python streaming scanner; they do not buffer the entire file in Python memory.
- The app does not extract document text, read chats, OCR images, render previews, unpack archives, execute, modify, upload or delete files.
- Share files from WhatsApp, Telegram, browsers and file managers to SATARK, or select files/folders using Android's system pickers.
- Only user-shared files and explicitly granted folder trees are accessible. Private WhatsApp/Telegram databases and other apps' private directories are inaccessible by design.

## Native UI architecture

The app uses a single-activity Jetpack Compose interface with a small SATARK design system: charcoal surfaces, restrained mint/violet/amber accents, high-contrast typography, accessible action targets and explicit status/result states. Compose is presentation only; file access, SAF grants, WorkManager scheduling, evidence storage and Python scanning remain in the existing platform/engine layers. No scan or storage capability is simulated by the UI.

## Build

Requirements: JDK 17, Android SDK Platform 36 / Build Tools 36.0.0, Gradle 8.13, Android Gradle Plugin 8.13.2, and Python 3.13 for Chaquopy build integration. The app targets Android 16 / API 36 (Google Play target requirement) and has `minSdk = 24`. The published build supports **64-bit ARM (`arm64-v8a`) Android devices** and **`x86_64` emulators** only; 32-bit ARM (`armeabi-v7a`) devices are not supported by this Python 3.13 build.

    gradle -p android --no-daemon :app:assembleDebug

The debug APK is written to android/app/build/outputs/apk/debug/app-debug.apk. GitHub Actions builds and uploads the APK as satark-file-guard-debug-apk.

## Use

1. Install the debug APK on an API 24+ **64-bit ARM (`arm64-v8a`) device** or an `x86_64` emulator. An API 24 device with only a 32-bit ARM ABI is not supported.
2. Share one or more files from WhatsApp or Telegram to SATARK, or use Choose a file.
3. For folder scanning, choose a folder through Android's directory picker and grant read access.
4. Start an immediate scan or opt into best-effort 15-minute / daily WorkManager rescans.
5. Import EMBER2024 CSV part(s), the converter `*_manifest.json`, and the matching `ember2024_download_*.json` source manifest together. SATARK verifies the source-manifest digest, pinned revision, archive provenance records and each CSV part's SHA-256 before import. Keep both manifests and record the dataset cutoff.
6. View imported historical hash coverage, recent scan history and evidence reports, including each report's integrity digest.
7. Export the latest metadata-only JSON evidence report through Android's system document picker. The report includes its evidence digest and local audit-chain entry.
8. Verify the local hash-chained evidence history from the Scan History panel. This detects edits/reordering within the retained chain but is not a digital signature or remote proof of authenticity.
9. Clear local scan history and its audit chain independently from the intelligence database.

## Historical dataset

The default research source is EMBER2024, with labelled feature metadata covering Win32, Win64, .NET, APK, ELF and PDF samples collected through 2024-12-14. EMBER2024 is a research dataset, not a complete universal hash feed. SATARK converts metadata hashes/labels to CSV; it does not download or bundle malware binaries. Download and conversion are explicit operator actions on a trusted development machine. Transfer the generated CSV parts to the phone for local import.

Start with a balanced, manageable historical subset such as APK training metadata (about 208,000 labelled records in the published corpus). Run the manual **Prepare EMBER2024 historical snapshot** workflow with split `train` and file type `APK`, or run these commands locally:

    python scripts/download_ember2024.py --output-dir data/ember2024 --split train --file-type APK
    python scripts/import_ember2024.py --input-dir data/ember2024 --output-dir data/ember2024-csv --split train --file-type APK

Then import the generated CSV part(s) in the app and keep the generated manifest alongside the snapshot. Repeat for PDF, ELF or PE if you want broader format coverage. The upstream challenge set contains 6,315 malicious-only records, but its archive digest is not yet pinned in SATARK's downloader; do not use it as the default starter pack. Do not combine conflicting labels; the importer rejects a hash whose existing label conflicts.

The frozen database does not learn new threat intelligence. A newly discovered malware sample, or a modified sample with a different SHA-256, may not match the historical hash table. The app displays imported total, malicious and benign counts so users can see whether hash intelligence is actually installed.

## Background scanning and Android limits

WorkManager's periodic interval minimum is 15 minutes, but execution is inexact and can be delayed by Doze, battery optimization, provider availability or OEM behavior. Periodic scans also defer when Android reports low battery or low storage. SATARK therefore provides event-driven Share-to-SATARK scanning plus best-effort folder rescans; it cannot promise uninterrupted, second-by-second 24/7 monitoring.

Android 11+ restricts access to other apps' private data and app-specific external directories. SATARK cannot bypass these controls. A folder tree must be explicitly selected by the user, and Android may block protected locations such as Android/data, Android/obb and the Download root from tree selection.

## Limits

- Maximum 64 MB per file; up to 20 shared files per foreground share event.
- Folder worker: bounded by file count, depth and total bytes per run.
- The Android build uses SHA-256, format signatures, extension checks and conservative built-in byte-pattern heuristics for selected PDF, OLE, PowerShell, JavaScript and DEX markers. These are triage signals, not definitive malware verdicts. Native YARA is not bundled in the mobile APK; the optional desktop YARA starter rules are available on desktop only.
- CI-built APKs include a compact, checksum-verified EMBER2024 APK training hash database (malicious and benign labels). On first launch SATARK copies the SQLite asset into app-private storage and verifies its SHA-256. Local developer builds without the CI-generated assets start empty and can import the same snapshot manually.
- The user can restore the bundled starter snapshot from the Intelligence panel; this replaces imported indicator data but preserves scan history.
- A no-match verdict means only that enabled local checks found no indicator; it is not a guarantee of safety.

## Privacy

All Android scan processing, imported intelligence, scan history and generated report data remain local unless the user explicitly chooses a destination when exporting a report. Exported reports contain hashes and evidence metadata, never original file bytes or extracted document text. The app manifest intentionally omits the Internet permission. Foreground and background scans copy authorized URIs to bounded app-private temporary files, then stream SHA-256 and signature inspection through Python. Temporary files are deleted after each scan. EMBER2024 imports require the matching manifest and per-part checksum verification. The source URI is read only under the temporary share grant; folder URI access is persisted only after explicit user selection and can be revoked in the app.
