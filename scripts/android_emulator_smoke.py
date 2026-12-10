#!/usr/bin/env python3
"""Smoke-test the exact SATARK APK on an Android emulator.

The check selects and scans a harmless fixture through Android DocumentsUI,
verifies the rendered SHA-256 evidence output, and exercises scan-history
filters. It is not full control coverage or physical-device QA.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import time
from pathlib import Path
import xml.etree.ElementTree as ET


PACKAGE = "com.satark.mobile"
ACTIVITY = f"{PACKAGE}/.MainActivity"


def run(*args: str, timeout: int = 45, check: bool = True) -> str:
    result = subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout)
    return result.stdout + (result.stderr if not check else "")


def dump_hierarchy(path: Path) -> str:
    run("adb", "shell", "uiautomator", "dump", "/sdcard/satark-window.xml", timeout=60)
    run("adb", "pull", "/sdcard/satark-window.xml", str(path), timeout=60)
    return path.read_text(encoding="utf-8")


def visible_node_bounds(xml_text: str, label: str) -> tuple[int, int] | None:
    """Find a visible exact text/content-description node for robust UI taps."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    for node in root.iter("node"):
        if node.attrib.get("text") != label and node.attrib.get("content-desc") != label:
            continue
        match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.attrib.get("bounds", ""))
        if match:
            left, top, right, bottom = map(int, match.groups())
            return (left + right) // 2, (top + bottom) // 2
    return None


def resource_id_bounds(xml_text: str, resource_id: str) -> tuple[int, int] | None:
    """Locate a node by Android resource id (stable across themes, unlike button text casing)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    for node in root.iter("node"):
        if node.attrib.get("resource-id") != resource_id:
            continue
        match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.attrib.get("bounds", ""))
        if match:
            left, top, right, bottom = map(int, match.groups())
            if bottom > top and right > left:
                return (left + right) // 2, (top + bottom) // 2
    return None


def tap_dialog_positive(xml_path: Path, label: str) -> bool:
    """Tap an AlertDialog positive button by label, case-insensitively, falling back to android:id/button1."""
    xml_text = xml_path.read_text(encoding="utf-8")
    bounds = visible_node_bounds(xml_text, label) or visible_node_bounds(xml_text, label.upper()) \
        or resource_id_bounds(xml_text, "android:id/button1")
    if bounds is None:
        print("=== dialog hierarchy at failure ===")
        print(xml_text[-6000:])
        return False
    run("adb", "shell", "input", "tap", str(bounds[0]), str(bounds[1]), timeout=20)
    return True


def tap_visible_text(xml_path: Path, label: str) -> bool:
    bounds = visible_node_bounds(xml_path.read_text(encoding="utf-8"), label)
    if bounds is None:
        return False
    run("adb", "shell", "input", "tap", str(bounds[0]), str(bounds[1]), timeout=20)
    return True


def tap_after_scrolling(xml_path: Path, label: str, width: int, height: int, sweeps: int = 8) -> bool:
    """Tap a label wherever it sits on the long screen: look at the current view, then sweep down, then back up.

    The layout order can differ between Android images, so the test must not assume the control is in the first
    viewport after returning to the top.
    """
    x = width // 2
    if tap_visible_text(xml_path, label):
        return True
    for start, end in ((0.80, 0.30), (0.30, 0.80)):
        for _ in range(sweeps):
            run("adb", "shell", "input", "swipe", str(x), str(int(height * start)), str(x), str(int(height * end)), "350")
            time.sleep(0.5)
            dump_hierarchy(xml_path)
            if tap_visible_text(xml_path, label):
                return True
    return False


def wait_for_visible_text(xml_path: Path, label: str, timeout: int = 30) -> str | None:
    """Wait for an exact UI text/content-description label in the current Android window."""
    deadline = time.monotonic() + timeout
    latest = ""
    while time.monotonic() < deadline:
        try:
            latest = dump_hierarchy(xml_path)
            if label in latest:
                return latest
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            pass
        time.sleep(0.5)
    return None


def activity_snapshot() -> str:
    """Read multiple Android surfaces because dumpsys output differs by API image."""
    chunks: list[str] = []
    for command in (
        ("adb", "shell", "dumpsys", "activity", "activities"),
        ("adb", "shell", "dumpsys", "activity", "top"),
        ("adb", "shell", "dumpsys", "window"),
    ):
        try:
            chunks.append(run(*command, timeout=30))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
            chunks.append(f"{command[-1]} unavailable: {error}")
    return "\n".join(chunks)


def is_satark_foreground(snapshot: str) -> bool:
    """Check the actual foreground surface, not merely a live background app task."""
    lines = snapshot.splitlines()
    # topResumedActivity can still name SATARK while Android overlays an ANR
    # dialog. Treat the focused window as authoritative for actual interactivity.
    if any("application not responding" in line.lower() for line in lines):
        return False
    # Prefer the strongest foreground signal available. Do not combine
    # top-resumed, focused-window and legacy resumed records: on some Android
    # images a background app remains in mResumedActivity while the system
    # permission controller owns topResumedActivity.
    priority_groups = (
        ("topresumedactivity",),
        ("mcurrentfocus", "mfocusedwindow"),
        ("mresumedactivity", "resumedactivity"),
    )
    for markers in priority_groups:
        authoritative = [
            line.lower() for line in lines
            if any(marker in line.lower() for marker in markers)
        ]
        if authoritative:
            return any(PACKAGE in line and "mainactivity" in line for line in authoritative)

    # Some emulator images expose only the compact "ACTIVITY ... state=RESUMED"
    # form. Accept that fallback only when no explicit foreground record exists.
    for index, line in enumerate(lines):
        lowered = line.lower()
        if "activity " in lowered and PACKAGE in lowered and "mainactivity" in lowered:
            block = "\n".join(lines[index:index + 5]).lower()
            if "state=resumed" in block or "state: resumed" in block:
                return True
    return False


def failure_diagnostics(start_output: str, artifact_dir: Path) -> None:
    """Persist useful failure context instead of reporting only a timeout."""
    snapshot = activity_snapshot()
    diagnostics = [
        "=== am start -W output ===",
        start_output,
        "=== foreground activity snapshot ===",
        snapshot,
    ]
    for label, command in (
        ("CPU usage", ("adb", "shell", "dumpsys", "cpuinfo")),
        ("SATARK memory", ("adb", "shell", "dumpsys", "meminfo", PACKAGE)),
    ):
        try:
            diagnostics.extend((f"=== {label} ===", run(*command, timeout=45, check=False)))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
            diagnostics.append(f"=== {label} unavailable: {error} ===")
    try:
        logs = run("adb", "logcat", "-d", "-t", "12000", timeout=60, check=False)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        logs = f"Unable to collect logcat: {error}"
    log_path = artifact_dir / "satark-emulator-logcat.txt"
    log_path.write_text(logs, encoding="utf-8")
    try:
        run("adb", "shell", "screencap", "-p", "/sdcard/satark-screen.png", timeout=30)
        run("adb", "pull", "/sdcard/satark-screen.png", str(artifact_dir / "satark-screen.png"), timeout=30)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        pass
    diagnostics.extend(("=== recent app/system errors (full logcat saved) ===", "\n".join(
        line for line in logs.splitlines()
        if PACKAGE in line or any(marker in line.lower() for marker in (
            "fatal exception", "fatal signal", "chaquopy", "androidruntime",
            "unable to start", "permission denial", "crash"
        ))
    )[-12000:]))
    print("\n".join(diagnostics))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact-dir", type=Path, default=Path("artifacts"))
    args = parser.parse_args()
    apk = args.artifact_dir / "apk" / "app-debug.apk"
    if not apk.is_file() or apk.stat().st_size == 0:
        raise SystemExit(f"debug APK is missing or empty: {apk}")

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    print(run("adb", "install", "-r", str(apk), timeout=180))
    # Android 13+ otherwise opens the notification permission dialog on first
    # launch, making the app's activity look backgrounded to the smoke check.
    # Pre-grant only this non-sensitive notification permission in the disposable
    # CI emulator; physical-device consent behavior remains a manual QA item.
    run("adb", "shell", "pm", "grant", PACKAGE, "android.permission.POST_NOTIFICATIONS", check=False)
    run("adb", "shell", "am", "force-stop", PACKAGE)
    start_output = run("adb", "shell", "am", "start", "-W", "-n", ACTIVITY, timeout=90, check=False)
    if "Error:" in start_output or "Exception" in start_output:
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("Android rejected the SATARK launch intent; see emulator diagnostics")

    deadline = time.monotonic() + 180
    xml_path = args.artifact_dir / "satark-window.xml"
    snapshots: list[str] = []
    while time.monotonic() < deadline:
        try:

                snapshots = [dump_hierarchy(xml_path)]
                break
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            pass
        time.sleep(3)

    if not snapshots:
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK MainActivity did not become the foreground activity on the emulator")

    # Scroll through the long single-screen app using the emulator's actual
    # display dimensions; fixed pixel coordinates are brittle across AVDs.
    size_output = run("adb", "shell", "wm", "size", timeout=20)
    match = re.search(r"(\d+)x(\d+)", size_output)
    if not match:
        raise SystemExit("Unable to determine emulator display dimensions")
    width, height = int(match.group(1)), int(match.group(2))
    x = width // 2
    for _ in range(6):
        try:
            run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.88)),
                str(x), str(int(height * 0.28)), "450")
            time.sleep(0.7)
            snapshots.append(dump_hierarchy(xml_path))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            break

    combined = "\n".join(snapshots)
    required = ("File Guard", "Choose files to scan", "Choose a folder to monitor")
    missing = [label for label in required if label not in combined]
    if missing:
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK UI is missing expected labels or accessible controls: " + ", ".join(missing))

    # Exercise the real history filter dialog and empty-result state on the
    # disposable emulator. Python bridge tests separately cover populated,
    # literal-safe search and exact verdict filtering against SQLite.
    # Return to the top before opening history. The first scroll sweep above
    # intentionally inspected the bottom of the long screen, where Android may
    # still report a clipped top-row button with bounds touching the status bar.
    # A clipped accessibility node is not a safe tap target.
    for _ in range(2):
        run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.24)),
            str(x), str(int(height * 0.86)), "400")
        time.sleep(0.5)
    dump_hierarchy(xml_path)

    # Exercise a real, harmless file scan through Android's ACTION_OPEN_DOCUMENT
    # picker. This verifies URI hand-off, bounded local scanning, SHA-256 evidence
    # generation and result rendering—not merely the presence of the button.
    smoke_name = "satark-emulator-smoke.txt"
    smoke_file = args.artifact_dir / smoke_name
    smoke_file.write_text(
        "SATARK Android emulator acceptance fixture. Harmless plain-text content.\n",
        encoding="utf-8",
    )
    run("adb", "shell", "mkdir", "-p", "/sdcard/Download")
    run("adb", "push", str(smoke_file), f"/sdcard/Download/{smoke_name}", timeout=30)
    if not tap_after_scrolling(xml_path, "Choose files to scan", width, height):
        print("=== window hierarchy at failure ===")
        print(xml_path.read_text(encoding="utf-8")[-6000:])
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK file-scan action was not clickable on the emulator")

    picker_xml = wait_for_visible_text(xml_path, smoke_name, timeout=8)
    if picker_xml is None:
        # The Android DocumentsUI picker may open in Recents. Open its roots
        # drawer and navigate to the Downloads folder created above.
        picker_xml = dump_hierarchy(xml_path)
        if "Downloads" not in picker_xml:
            if not tap_visible_text(xml_path, "Show roots"):
                failure_diagnostics(start_output, args.artifact_dir)
                raise SystemExit("Android document picker did not expose its location drawer")
            picker_xml = wait_for_visible_text(xml_path, "Downloads", timeout=15)
        if picker_xml is None or not tap_visible_text(xml_path, "Downloads"):
            failure_diagnostics(start_output, args.artifact_dir)
            raise SystemExit("Android document picker could not open Downloads")
        picker_xml = wait_for_visible_text(xml_path, smoke_name, timeout=20)
    if picker_xml is None or not tap_visible_text(xml_path, smoke_name):
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("Android document picker did not expose the synthetic scan file")

    # Multi-select mode requires the picker confirmation action. Some Android
    # builds close the picker immediately after the selected file is opened.
    time.sleep(0.5)
    picker_xml = dump_hierarchy(xml_path)
    if "Open" in picker_xml:
        tap_visible_text(xml_path, "Open")
    elif "Select" in picker_xml:
        tap_visible_text(xml_path, "Select")

    scan_deadline = time.monotonic() + 180
    scan_xml = ""
    seen = ""
    polls = 0
    while time.monotonic() < scan_deadline:
        try:
            scan_xml = dump_hierarchy(xml_path)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            time.sleep(1)
            continue
        # The status line is at the top of the page and the result card at the bottom, so no single viewport holds
        # both. Accumulate what each scroll position reported across the wait.
        seen += "\n" + scan_xml
        if "SCAN FINISHED" in seen and smoke_name in seen and "SHA-256:" in seen and "Evidence report SHA-256:" in seen:
            break
        # uiautomator only reports what is on screen and the result card sits further down the long page, so
        # page through the screen (and return to the top) while the scan runs instead of watching one viewport.
        polls += 1
        if polls % 6 == 0:
            for _ in range(8):
                run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.25)), str(x), str(int(height * 0.85)), "250")
        else:
            run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.80)), str(x), str(int(height * 0.35)), "300")
        time.sleep(1)
    if not ("SCAN FINISHED" in seen and smoke_name in seen and "SHA-256:" in seen and "Evidence report SHA-256:" in seen):
        print("=== visible text and descriptions at scan failure ===")
        try:
            for node in ET.fromstring(scan_xml).iter("node"):
                shown = node.attrib.get("text") or node.attrib.get("content-desc")
                if shown:
                    print(f"{node.attrib.get('package', '?')} | {shown[:160]}")
        except ET.ParseError:
            print(scan_xml[-4000:])
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK did not complete the synthetic file scan and render its SHA-256 evidence output")
    run("adb", "shell", "rm", "-f", f"/sdcard/Download/{smoke_name}", check=False, timeout=20)

    history_opened = False
    for _ in range(8):
        if tap_visible_text(xml_path, "Search and filter scan history"):
            history_opened = True
            break
        # Scroll down through the long page (finger moves upward) to reveal
        # the history section. Repeating the prior top-return gesture here
        # kept the test pinned to the first viewport on Android 15.
        run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.88)),
            str(x), str(int(height * 0.28)), "350")
        time.sleep(0.5)
        dump_hierarchy(xml_path)
    if not history_opened:
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK scan-history filter action was not reachable on the emulator")

    dialog_deadline = time.monotonic() + 20
    dialog_xml = ""
    while time.monotonic() < dialog_deadline:
        time.sleep(0.4)
        dialog_xml = dump_hierarchy(xml_path)
        if all(label in dialog_xml for label in (
            "Search scan history", "Filename, SHA-256, or file type", "Filter scan history by verdict"
        )):
            break
    if not all(label in dialog_xml for label in (
        "Search scan history", "Filename, SHA-256, or file type", "Filter scan history by verdict"
    )):
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK history search/verdict controls did not appear in the emulator dialog")
    if not tap_visible_text(xml_path, "Filter scan history by verdict"):
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK history verdict selector was not clickable on the emulator")
    verdict_deadline = time.monotonic() + 10
    verdict_xml = ""
    while time.monotonic() < verdict_deadline:
        time.sleep(0.3)
        verdict_xml = dump_hierarchy(xml_path)
        if 'text="Suspicious"' in verdict_xml:
            break
    if not tap_visible_text(xml_path, "Suspicious"):
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK history verdict selector did not expose the Suspicious filter")
    # Selecting a Spinner item changes the accessibility hierarchy. Refresh
    # before locating Search; using the pre-selection dropdown XML misses the
    # dialog action even though it is visible on screen.
    time.sleep(0.4)
    dump_hierarchy(xml_path)
    if not tap_dialog_positive(xml_path, "Search"):
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK history filter dialog did not expose its Search action")
    result_deadline = time.monotonic() + 30
    result_xml = ""
    while time.monotonic() < result_deadline:
        time.sleep(0.5)
        result_xml = dump_hierarchy(xml_path)
        if "No local scan history matches: Suspicious" in result_xml:
            break
        run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.82)),
            str(x), str(int(height * 0.35)), "350")
    if "No local scan history matches: Suspicious" not in result_xml:
        failure_diagnostics(start_output, args.artifact_dir)
        raise SystemExit("SATARK history verdict filter did not return the expected empty-state result")

    logs = run("adb", "logcat", "-d", "-t", "4000", timeout=60)
    fatal = ("FATAL EXCEPTION", "com.chaquo.python.PyException")
    if any(marker in logs for marker in fatal):
        (args.artifact_dir / "satark-emulator-logcat.txt").write_text(logs, encoding="utf-8")
        raise SystemExit("SATARK crashed during emulator launch; inspect satark-emulator-logcat.txt")
    # Keep a reproducible visual artifact from successful runs, not only failures.
    for _ in range(8):
        run("adb", "shell", "input", "swipe", str(x), str(int(height * 0.22)),
            str(x), str(int(height * 0.88)), "350")
        time.sleep(0.3)
    run("adb", "shell", "screencap", "-p", "/sdcard/satark-screen.png", timeout=30)
    run("adb", "pull", "/sdcard/satark-screen.png", str(args.artifact_dir / "satark-screen.png"), timeout=30)
    dump_hierarchy(xml_path)

    print("SATARK emulator smoke passed: app launch, real local file scan, SHA-256 evidence output, scan-history filters and empty state verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
