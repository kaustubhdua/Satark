# Owner acceptance runbook

These runs need hardware, accounts or network access that the build sandbox did not have. Nothing here has been executed; every row stays NOT TESTED in `RELEASE_ACCEPTANCE_MATRIX.md` until you attach the evidence listed. Record the commit SHA you tested with each run.

## 1. Linux host with systemd (FIRSTLIGHT native sensor and response)
Use a disposable VM (Debian or Ubuntu with nftables). Do not use a machine you care about.
1. `sudo scripts/install_firstlight_native_sensor.sh` with the API URL and one-time sensor key from the Sensors panel.
2. `systemctl status satark-firstlight-collect.timer satark-firstlight-upload.timer satark-firstlight-response.timer satark-firstlight-firewall.service`
3. Generate failures: `for i in 1 2 3 4 5 6; do ssh baduser@localhost true; done`. Expect a "Repeated failed endpoint authentications" finding in the case within a few minutes.
4. Run `sudo scripts/accept_native_response_host.sh` (firewall test; touches only the `satark_firstlight` nftables table).
5. Reboot, then confirm the timers resume and the spool replays without duplicate evidence.
6. Rotate the key in the UI; confirm the old key is rejected and the new one works. Revoke; confirm uploads stop.
Evidence: the script output, `journalctl -u 'satark-firstlight-*'`, the case export, the SHA.

## 2. Android File Guard
1. Install Android Studio or the command-line SDK. In CI, the emulator job already covers launch, a file scan through the system picker and history filters.
2. Instrumentation tests and offline manifest check: run the Gradle tasks in `android/README.md`.
3. Signing: create your own keystore (`keytool -genkeypair ...`), keep it offline, add it as repository secrets as described in `FILE_GUARD_ACCEPTANCE.md`, and build a signed release. The signing key must come from you; it was never generated or stored here.
4. Physical device: `python scripts/android_physical_device_acceptance.py` for the baseline, then the manual share, folder-grant and upgrade checks it lists. Test an upgrade from the previous signed build.
Evidence: signed APK SHA-256 and certificate fingerprint, the device report JSON, test logs.

## 3. Hosted environment
Per `PRODUCTION_DEPLOYMENT.md` and `PRODUCTION_BACKUPS.md`:
1. Sign up, log in and complete MFA against the deployed site.
2. Restart the worker mid-investigation (`docker compose restart firstlight-investigation-worker`) and confirm the job resumes once.
3. Run the backup job to an off-host restic repository, then restore into an isolated database and verify row counts and the evidence digests.
4. Run the browser and accessibility smoke against the deployed SHA (`web/tests/run-live-browser-smoke.mjs`).

## 4. Release gate
Merge only after the above are PASS and CI is green on the merge SHA. Deploy approval is yours.
