"""SATARK end-to-end demonstration: causal investigation, File Guard recovery and prevention, fully offline.

SIMULATED ATTACK, HARMLESS: everything happens inside a new temporary folder. A small "attacker" script is written
there and run as a real child process; it only scrambles sample files it was given inside that folder, renames them,
drops a note and adds a start-up entry inside the demo's own fake home folder. Nothing outside the temporary folder
is read or changed, and the folder is deleted at the end (keep it with --keep).

The events are recorded by this demo (real process ids and times of what it actually did), not by an OS sensor, and
are labelled that way. On a protected machine the FIRSTLIGHT sensor or an imported Sysmon/auditd log provides them.

Run:  python scripts/demo_causal_recovery.py            (asks before restoring)
      python scripts/demo_causal_recovery.py --approve  (non-interactive, for CI)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from file_guard.recovery import KeyRing, SnapshotStore  # noqa: E402
from firstlight_threat_memory import ThreatMemory  # noqa: E402
from satark_causal_recovery import respond  # noqa: E402

ATTACKER = r'''
import json, os, sys, time
from datetime import datetime, timezone
folder, home, log = sys.argv[1], sys.argv[2], sys.argv[3]
me = os.getpid()
def note(kind, **fields):
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"type": kind, "time": datetime.now(timezone.utc).isoformat(), "pid": me, **fields}) + "\n")
# Record this process's own start: on some systems the program the parent launched is a stub that starts this one.
note("process_start", ppid=os.getppid(), image=sys.executable, cmdline=" ".join([sys.executable] + sys.argv))
for name in sorted(os.listdir(folder)):
    path = os.path.join(folder, name)
    if not os.path.isfile(path) or not name.endswith((".txt", ".md", ".csv")):
        continue
    data = open(path, "rb").read()
    note("file_read", path=path)
    with open(path, "wb") as f:
        f.write(bytes(b ^ 0x5A for b in data))
    note("file_write", path=path)
    os.replace(path, path + ".locked")
    note("file_rename", path=path, new_path=path + ".locked")
ransom = os.path.join(folder, "HOW_TO_RECOVER.txt")
open(ransom, "w").write("SATARK DEMO: this note was written by a harmless simulated attacker.\n")
note("file_create", path=ransom)
autostart = os.path.join(home, ".config", "autostart", "updater.desktop")
os.makedirs(os.path.dirname(autostart), exist_ok=True)
open(autostart, "w").write("[Desktop Entry]\nExec=" + sys.executable + " " + os.path.abspath(__file__) + "\n")
note("file_create", path=autostart)
'''


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def say(text: str = "") -> None:
    print(text, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--approve", action="store_true", help="approve the recovery plan without asking (CI)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary folder for inspection")
    parser.add_argument("--json", type=Path, help="write a machine-readable summary here")
    args = parser.parse_args(argv)

    base = Path(tempfile.mkdtemp(prefix="satark-demo-"))
    summary: dict = {"label": "SIMULATED, HARMLESS DEMONSTRATION; events recorded by the demo, not an OS sensor"}
    try:
        home = base / "home"
        folder = home / "Documents"
        downloads = home / "Downloads"
        folder.mkdir(parents=True)
        downloads.mkdir(parents=True)
        for i in range(24):
            (folder / f"report-{i:02d}.txt").write_text(f"Quarterly report {i}\n" + "figures " * 50, encoding="utf-8")
        (folder / "budget.csv").write_text("item,amount\nrent,100\n", encoding="utf-8")
        say("SATARK causal security and recovery demo (SIMULATED, HARMLESS, OFFLINE)")
        say(f"Working folder: {base}")

        keys = KeyRing(base / "satark" / "keys.json")
        store = SnapshotStore(base / "satark" / "store", keys)
        memory = ThreatMemory(base / "satark" / "memory.sqlite3")
        snap = store.snapshot(folder, "known good")
        say(f"\n[File Guard] Trusted, encrypted snapshot #{snap['seq']} of {len(snap['files'])} files.")
        time.sleep(0.05)

        # 1-2. A suspicious program is dropped and run; it touches files in a burst.
        events: list[dict] = []
        log = base / "events.jsonl"
        script = downloads / "invoice_viewer.py"
        script.write_text(ATTACKER, encoding="utf-8")
        events.append({"id": "demo-drop", "type": "file_create", "time": iso_now(), "host": "demo",
                       "process": {"pid": os.getpid(), "image": sys.executable}, "file": {"path": str(script)}})
        cmd = [sys.executable, str(script), str(folder), str(home), str(log)]
        started = iso_now()
        child = subprocess.Popen(cmd)
        events.append({"id": "demo-start", "type": "process_start", "time": started, "host": "demo",
                       "process": {"pid": child.pid, "ppid": os.getpid(), "image": sys.executable,
                                   "cmdline": " ".join(f'"{c}"' if " " in c else c for c in cmd)},
                       "parent": {"image": sys.executable}})
        child.wait(timeout=60)
        for index, line in enumerate(log.read_text(encoding="utf-8").splitlines()):
            record = json.loads(line)
            if record["type"] == "process_start":
                event = {"id": f"demo-{index:03d}", "type": "process_start", "time": record["time"], "host": "demo",
                         "process": {"pid": record["pid"], "ppid": record["ppid"], "image": record["image"], "cmdline": record["cmdline"]}}
            else:
                event = {"id": f"demo-{index:03d}", "type": record["type"], "time": record["time"], "host": "demo",
                         "process": {"pid": record["pid"]}, "file": {"path": record["path"], "new_path": record.get("new_path", "")}}
            events.append(event)
        say(f"[Simulated attack] {Path(script).name} ran as pid {child.pid} and produced {len(events)} recorded events.")

        # 3-10. Investigate, plan, approve, restore, verify, prevent.
        def ask(plan: dict) -> bool:
            say("\n[Recovery plan] from trusted snapshot #%d: %s" % (plan["baseline_seq"], plan["summary"]))
            for action in plan["actions"][:8]:
                say(f"   {action['action']:<12} {action['path']}")
            if len(plan["actions"]) > 8:
                say(f"   ... and {len(plan['actions']) - 8} more")
            for warning in plan["warnings"]:
                say("   WARNING: " + warning)
            if args.approve:
                say("   Approved (--approve).")
                return True
            return input("   Approve this plan? Type 'yes' to restore: ").strip().lower() == "yes"

        began = time.perf_counter()
        result = respond(events, store, folder, memory, approve=ask)
        chain = result["chain"]
        if chain is None:
            say("No attack chain was found.")
            return 1
        say("\n[FIRSTLIGHT] Causal chain, confidence %s (%s)" % (chain["confidence"], chain["confidence_reason"]))
        for finding in chain["findings"]:
            say(f"   - {finding['title']}  [evidence: {', '.join(finding['evidence'][:4])}{'...' if len(finding['evidence']) > 4 else ''}]")
        say(f"   Affected: {len(chain['affected']['files_changed'])} files changed, start-up entries: "
            f"{chain['affected']['startup_locations']}")
        if result["applied"]:
            verification = result["applied"]["verification"]
            say(f"\n[File Guard] Restored and verified: {verification['ok']} ({verification['checked']} files checked, "
                f"{result['applied']['seconds']} s). Replaced copies kept in quarantine.")
        else:
            say("\n[File Guard] Not restored (not approved).")
        say("\n[Prevention] Smallest intervention (proposals only, nothing was run):")
        for option in result["prevention"]["chosen"]:
            say(f"   - {option['kind']}: {option.get('program') or option['target']}  ({option['side_effects']})")
        for rule in memory.rules("proposed"):
            say(f"   Rule proposed for a person to approve: {rule['rule']}")
        intact = all((folder / f"report-{i:02d}.txt").read_text(encoding="utf-8").startswith(f"Quarterly report {i}\n")
                     for i in range(24)) if result["applied"] else False
        summary.update({
            "confidence": chain["confidence"], "findings": [f["code"] for f in chain["findings"]],
            "plan_actions": len(result["plan"]["actions"]), "restored_and_verified": bool(result["applied"] and result["applied"]["verification"]["ok"]),
            "documents_intact_after_restore": intact, "prevention": [o["kind"] for o in result["prevention"]["chosen"]],
            "rules_proposed": len(memory.rules("proposed")), "ledger_ok": memory.verify_ledger()["ok"],
            "journal_ok": store.journal.verify()["ok"], "seconds": round(time.perf_counter() - began, 3),
        })
        say(f"\nDocuments intact after restore: {intact}. Threat memory ledger intact: {summary['ledger_ok']}.")
        memory.close()
        if args.json:
            args.json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return 0 if summary["restored_and_verified"] or not args.approve else 2
    finally:
        if not args.keep:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
