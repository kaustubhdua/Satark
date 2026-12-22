"""Pre-execution consequence simulator for shell scripts and command lines.

SIMULATION ONLY: the script is never executed and no real file is touched. Commands are read from the text, and their
file effects are applied with plain Python to placeholder entries in a disposable in-memory model that mirrors a
listing of the target (names only, no contents); nothing is written to disk. The report says which resources would be affected, which steps
need administrator rights, which create persistence, which are destructive, and what to contain. Lines the simulator
cannot model are listed as "not simulated" instead of being guessed.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
import shlex
from typing import Any, Iterable

MAX_SCRIPT_CHARS = 256 * 1024
MAX_LISTING = 50_000
LABEL = "SIMULATED: nothing was run. Consequences are predicted from the script text against placeholder files."
DEFAULT_MODE = 0o644

PERSISTENCE = re.compile(
    r"^/etc/cron|^/var/spool/cron/|/etc/systemd/system/|/lib/systemd/system/|/\.config/systemd/user/|^/etc/rc\.local$|"
    r"^/etc/init\.d/|/\.config/autostart/|/library/launch(?:agents|daemons)/|/\.ssh/authorized_keys$|/\.(?:bashrc|bash_profile|"
    r"profile|zshrc)$|^/etc/profile\.d/|^/etc/ld\.so\.preload$|^/etc/sudoers", re.IGNORECASE)
SYSTEM_PATH = re.compile(r"^/(?:etc|usr|bin|sbin|lib|lib64|boot|opt|var|root|sys|proc|dev)(?:/|$)")
SENSITIVE = re.compile(r"/\.ssh/|/\.aws/|/\.gnupg/|^/etc/shadow$|/\.config/(?:google-chrome|chromium)/|/\.mozilla/")
BLOCK_DEVICE = re.compile(r"^/dev/(?:sd[a-z]|nvme\d|hd[a-z]|mmcblk\d|disk\d)")


def _split_commands(script: str) -> list[tuple[int, str]]:
    """Split a script into simple commands with their line numbers (on ;, &&, || and newlines; pipes are kept)."""
    out = []
    joined = re.sub(r"\\\n", " ", script)
    for number, line in enumerate(joined.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for part in re.split(r"\s*(?:;|&&|\|\|)\s*", stripped):
            if part.strip():
                out.append((number, part.strip()))
    return out


class _Sandbox:
    """Placeholder files held in memory (path -> permission bits), standing for the real paths in the listing.

    Nothing is written to disk: the model is disposable by construction and behaves the same on every platform."""

    def __init__(self, listing: Iterable[str], home: str):
        self.home = home.rstrip("/") or "/root"
        self.entries: dict[str, int] = {}
        for count, path in enumerate(listing):
            if count >= MAX_LISTING:
                break
            self._touch(self._norm(path))

    def close(self) -> None:
        self.entries.clear()

    def _norm(self, path: str) -> str:
        path = path.strip().strip("'\"").replace("\\", "/")
        if re.match(r"^[A-Za-z]:/", path):
            path = "/" + path[3:]  # a drive letter is only a name here
        if path == "~" or path.startswith("~/"):
            path = self.home + path[1:]
        path = path.replace("$HOME", self.home).replace("${HOME}", self.home)
        return posixpath.normpath(path if path.startswith("/") else self.home + "/" + path)

    def _is_dir(self, path: str) -> bool:
        prefix = path.rstrip("/") + "/"
        return any(key.startswith(prefix) for key in self.entries)

    def _touch(self, path: str) -> None:
        if path not in self.entries and not self._is_dir(path):
            self.entries[path] = DEFAULT_MODE

    def files(self) -> dict[str, int]:
        return dict(self.entries)

    def expand(self, pattern: str) -> list[str]:
        norm = self._norm(pattern)
        if not any(ch in norm for ch in "*?["):
            return [norm]
        matches = [path for path in self.entries
                   if fnmatch.fnmatchcase(path, norm) or fnmatch.fnmatchcase(path, norm.rstrip("/") + "/*")]
        return sorted(matches) or [norm]

    def remove(self, path: str, recursive: bool) -> list[str]:
        if path in self.entries:
            del self.entries[path]
            return [path]
        if recursive and (self._is_dir(path) or path == "/"):
            prefix = "/" if path == "/" else path.rstrip("/") + "/"
            gone = sorted(key for key in self.entries if key.startswith(prefix))
            for key in gone:
                del self.entries[key]
            return gone
        return []

    def write(self, path: str) -> None:
        self._touch(path)

    def move(self, src: str, dst: str) -> None:
        if src not in self.entries and not self._is_dir(src):
            self._touch(src)
        if self._is_dir(dst):
            dst = dst.rstrip("/") + "/" + posixpath.basename(src)
        if src in self.entries:
            self.entries[dst] = self.entries.pop(src)
            return
        prefix = src.rstrip("/") + "/"
        for key in sorted(k for k in self.entries if k.startswith(prefix)):
            self.entries[dst.rstrip("/") + "/" + key[len(prefix):]] = self.entries.pop(key)

    def chmod(self, path: str, mode: str) -> None:
        self._touch(path)
        if path not in self.entries:
            return
        if re.fullmatch(r"[0-7]{3,4}", mode):
            self.entries[path] = int(mode, 8) & 0o777
        elif "+x" in mode:
            self.entries[path] |= 0o111


def simulate(script: str, *, listing: Iterable[str] = (), home: str = "/home/user", as_root: bool = False) -> dict[str, Any]:
    """Predict what running `script` would do. `listing` is a list of real paths (names only) to mirror."""
    if len(script) > MAX_SCRIPT_CHARS:
        raise ValueError("script too large to simulate")
    box = _Sandbox(listing, home)
    try:
        before = box.files()
        steps, not_simulated = [], []
        for number, command in _split_commands(script):
            step = _simulate_command(box, command, as_root)
            step["line"] = number
            if step["effect"] == "unknown":
                not_simulated.append({"line": number, "command": command[:300]})
            steps.append(step)
        after = box.files()
    finally:
        box.close()
    deleted = sorted(set(before) - set(after))
    created = sorted(set(after) - set(before))
    permission = sorted(p for p in after if p in before and after[p] != before[p])
    persistence = sorted({t for s in steps for t in s.get("persistence", [])})
    privileged = [s for s in steps if s.get("needs_admin")]
    destructive = [s for s in steps if s.get("destructive")]
    network = [s for s in steps if s.get("network")]
    risk = "high" if destructive or persistence or any(s.get("runs_remote_code") for s in steps) else \
        "medium" if privileged or network or permission else "low"
    return {
        "label": LABEL, "risk": risk,
        "affected": {"deleted": deleted, "created": created, "permissions_changed": permission,
                     "sensitive": sorted({p for p in deleted + created + permission if SENSITIVE.search(p)})},
        "persistence": persistence, "needs_admin": [_brief(s) for s in privileged],
        "destructive": [_brief(s) for s in destructive], "network": [_brief(s) for s in network],
        "containment": _containment(steps, persistence, deleted),
        "steps": steps, "not_simulated": not_simulated,
    }


def _brief(step: dict[str, Any]) -> dict[str, Any]:
    return {"line": step["line"], "command": step["command"][:200], "why": step.get("why", "")}


def _simulate_command(box: _Sandbox, command: str, as_root: bool) -> dict[str, Any]:
    step: dict[str, Any] = {"command": command[:300], "effect": "unknown"}
    if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bbase64\s+(?:-d|--decode)\b.*\|\s*(?:ba)?sh\b|\beval\b",
                 command):
        step.update(effect="runs downloaded or hidden code", runs_remote_code=True, network="curl" in command or "wget" in command,
                    why="code that is not in this script would run; its effects cannot be predicted")
        return step
    redirect = re.search(r"(>>?)\s*([^\s;&|]+)\s*$", command)
    try:
        words = shlex.split(re.sub(r"\s*\d?>>?\s*[^\s;&|]+\s*$", "", command) if redirect else command)
    except ValueError:
        return step
    if not words:
        return step
    sudo = False
    while words and words[0] in {"sudo", "doas", "nohup", "exec", "env", "command", "builtin"}:
        sudo = sudo or words[0] in {"sudo", "doas"}
        words = words[1:]
    if not words:
        return step
    program, args = posixpath.basename(words[0]), words[1:]
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
    paths = [a for a in args if not a.startswith("-")]

    def admin(targets: list[str]) -> bool:
        return sudo or as_root or any(SYSTEM_PATH.match(t) for t in targets)

    def mark(targets: list[str]) -> None:
        hits = [t for t in targets if PERSISTENCE.search(t)]
        if hits:
            step["persistence"] = hits
        if admin(targets):
            step["needs_admin"] = True

    if redirect and program in {"echo", "printf", "cat", "tee"} or (program == "tee" and paths):
        targets = [box._norm(redirect.group(2))] if redirect else [box._norm(p) for p in paths]
        for target in targets:
            box.write(target)
        step.update(effect="writes " + ", ".join(targets))
        mark(targets)
        return step
    if program == "rm":
        recursive = "r" in flags.lower()
        targets = [t for p in paths for t in box.expand(p)]
        gone = [g for t in targets for g in box.remove(t, recursive)]
        step.update(effect=f"deletes {len(gone)} file(s)", deleted=gone)
        if recursive and (len(gone) >= 20 or any(t in {"/", box.home} or SYSTEM_PATH.match(t) and t.count("/") <= 2 for t in targets)):
            step.update(destructive=True, why="recursive delete of a large or top-level folder")
        mark(targets)
        return step
    if program == "find" and ("-delete" in args or "-exec" in args and "rm" in args):
        root = box._norm(paths[0]) if paths else box.home
        gone = box.remove(root, True)
        step.update(effect=f"deletes up to {len(gone)} file(s) under {root}", destructive=len(gone) >= 20,
                    why="bulk delete with find" if len(gone) >= 20 else "")
        mark([root])
        return step
    if program in {"mv", "cp"} and len(paths) >= 2:
        sources = [t for p in paths[:-1] for t in box.expand(p)]
        dest = box._norm(paths[-1])
        for src in sources:
            if program == "mv":
                box.move(src, dest)
            else:
                box.write(dest if not box._is_dir(dest) else dest.rstrip("/") + "/" + posixpath.basename(src))
        step.update(effect=f"{'moves' if program == 'mv' else 'copies'} {len(sources)} item(s) to {dest}")
        mark([dest, *sources])
        return step
    if program in {"chmod", "chown", "chattr", "setfacl"} and len(paths) >= 2:
        mode, targets = paths[0], [t for p in paths[1:] for t in box.expand(p)]
        if program == "chmod":
            for target in targets:
                box.chmod(target, mode)
        step.update(effect=f"changes permissions or owner of {len(targets)} item(s)")
        if program == "chmod" and (mode.endswith("777") or "s" in mode or mode.startswith("4") or mode.startswith("2")):
            step["why"] = "makes files world-writable or set-id"
            step["needs_admin"] = True
        mark(targets)
        return step
    if program in {"dd", "mkfs", "shred", "wipefs", "fdisk", "parted"} or program.startswith("mkfs."):
        devices = [a.split("=", 1)[1] for a in args if a.startswith("of=")] + [p for p in paths if p.startswith("/dev/")]
        step.update(effect="writes raw data to a disk or wipes data", destructive=bool(devices and any(BLOCK_DEVICE.match(d) for d in devices))
                    or program in {"shred", "wipefs"} or program.startswith("mkfs"), needs_admin=True,
                    why="can make a disk or files unrecoverable")
        return step
    if program == "crontab":
        target = "/var/spool/cron/" + ("root" if sudo or as_root else posixpath.basename(box.home))
        if "-r" in args:
            step.update(effect="removes the scheduled tasks list")
        else:
            box.write(target)
            step.update(effect="installs scheduled tasks", persistence=[target])
        return step
    if program in {"systemctl", "launchctl", "update-rc.d", "chkconfig", "schtasks", "reg"}:
        verb = next((a.lower() for a in args if not a.startswith("-")), "")
        if verb in {"enable", "load", "bootstrap", "defaults", "/create", "add"} or program == "schtasks" and "/create" in [a.lower() for a in args]:
            step.update(effect=f"{program} {verb}: makes something start automatically", persistence=[f"{program}:{' '.join(args)[:120]}"],
                        needs_admin=program != "launchctl")
        elif verb in {"stop", "disable", "mask", "unload"}:
            step.update(effect=f"{program} {verb}: stops or disables a service", needs_admin=True,
                        destructive=any(s in " ".join(args) for s in ("firewall", "auditd", "apparmor", "selinux", "defender", "satark")),
                        why="turns off a protection" if any(s in " ".join(args) for s in ("firewall", "auditd", "apparmor", "defender", "satark")) else "")
        else:
            step.update(effect=f"{program} {verb}")
        return step
    if program in {"useradd", "adduser", "usermod", "passwd", "chpasswd", "visudo"}:
        step.update(effect="changes user accounts or passwords", needs_admin=True, persistence=[f"account:{' '.join(args)[:80]}"])
        return step
    if program in {"iptables", "nft", "ufw", "firewall-cmd", "netsh"}:
        step.update(effect="changes firewall rules", needs_admin=True,
                    destructive=bool(re.search(r"(?:^|\s)(?:-F|--flush|flush|disable|stop|reset)(?:\s|$)", " ".join(args))),
                    why="may remove network protection")
        return step
    if program in {"curl", "wget", "scp", "rsync", "nc", "ncat", "ftp"}:
        outputs = [args[i + 1] for i, a in enumerate(args[:-1]) if a in {"-o", "-O", "--output"}]
        for target in outputs:
            box.write(box._norm(target))
        step.update(effect="transfers data over the network" + (f" to {', '.join(outputs)}" if outputs else ""), network=True,
                    why="uploads or downloads data")
        return step
    if program in {"kill", "pkill", "killall"}:
        step.update(effect="stops processes", needs_admin=sudo or as_root)
        return step
    if program in {"history"} and "-c" in args or program == "unset" and "HISTFILE" in args:
        step.update(effect="erases shell history", destructive=True, why="removes evidence")
        return step
    if program in {"echo", "printf", "cd", "ls", "pwd", "true", "sleep", "test", "[", "export", "set", "mkdir", "touch", "cat"}:
        if program in {"mkdir", "touch"}:
            for target in paths:
                box.write(box._norm(target) + ("/.keep" if program == "mkdir" else ""))
            mark([box._norm(p) for p in paths])
        step.update(effect="harmless or local" if program not in {"touch"} else "creates empty files")
        return step
    return step


def _containment(steps: list[dict[str, Any]], persistence: list[str], deleted: list[str]) -> list[str]:
    advice = []
    if any(s.get("runs_remote_code") for s in steps):
        advice.append("Do not run it: it executes code fetched or decoded at run time. Inspect that code first, in a throwaway VM.")
    if any(s.get("destructive") for s in steps):
        advice.append("Take a File Guard snapshot (or a backup) of the affected folders before running anything.")
    if persistence:
        advice.append("If it was already run, remove these start-up entries: " + ", ".join(persistence[:8]))
    if any(s.get("needs_admin") for s in steps):
        advice.append("Run it without administrator rights if it is meant to work without them; refuse sudo for unknown scripts.")
    if any(s.get("network") for s in steps):
        advice.append("Review every address it contacts; block the ones you do not recognise.")
    if len(deleted) >= 20:
        advice.append(f"It would delete {len(deleted)} files in the mirrored folders.")
    return advice or ["No containment needed for what could be simulated; lines marked 'not simulated' still need a look."]
