"""Causal attack reconstruction for FIRSTLIGHT: a provenance graph of processes, files, network peers and alerts.

Offline and deterministic. Every edge comes from an explicit field of one recorded event (a pid/ppid pair, a file path
a process wrote, an image path a process was started from, a peer a process connected to); nothing is inferred from
timing alone, and an event that names no process is kept as an unattributed observation instead of being attached to
a guess. Findings name the edges and event ids that support them so an analyst can check every step.

Input: a list of normalised events (see EVENT_TYPES and normalise_event), or Sysmon-style records via from_sysmon().
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from datetime import datetime, timezone
from typing import Any, Iterable

EVENT_TYPES = frozenset({
    "process_start", "process_exit", "file_create", "file_write", "file_read", "file_delete", "file_rename",
    "file_chmod", "net_connect", "alert",
})
FILE_CHANGES = frozenset({"file_create", "file_write", "file_delete", "file_rename", "file_chmod"})
MAX_EVENTS = 200_000

_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh",
           "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "python", "python3",
           "python.exe", "perl", "ruby", "node", "osascript"}
_UNTRUSTED_ORIGINS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe",
                      "chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "thunderbird", "thunderbird.exe",
                      "firefox", "chrome", "chromium", "evince", "libreoffice", "soffice", "soffice.bin", "teams.exe"}
_PACKAGE_MANAGERS = {"apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "zypper", "pacman", "snapd", "msiexec.exe",
                     "trustedinstaller.exe", "tiworker.exe", "softwareupdate", "installer", "brew"}
_SYSTEM_ROOTS = {"init", "systemd", "launchd", "explorer.exe", "services.exe", "wininit.exe", "svchost.exe", "smss.exe"}

_PERSISTENCE = re.compile(
    r"(?:^|/)(?:etc/cron[^/]*/|var/spool/cron/|etc/systemd/system/|lib/systemd/system/|\.config/systemd/user/|"
    r"etc/rc\.local$|etc/init\.d/|\.config/autostart/|library/launchagents/|library/launchdaemons/|"
    r"\.ssh/authorized_keys$|\.bashrc$|\.bash_profile$|\.profile$|\.zshrc$|etc/profile\.d/|etc/ld\.so\.preload$)"
    r"|/start menu/programs/startup/|/currentversion/run(?:once)?(?:/|$)|/windows/system32/tasks/",
    re.IGNORECASE)
_TEMP_OR_DOWNLOAD = re.compile(r"(?:^|/)(?:tmp|var/tmp|dev/shm|downloads|temp)/|/appdata/local/temp/|/windows/temp/",
                               re.IGNORECASE)
_SENSITIVE = re.compile(r"(?:^|/)\.ssh/(?:id_[a-z0-9]+|known_hosts)$|(?:^|/)\.aws/credentials$|(?:^|/)\.gnupg/|"
                        r"/(?:login data|cookies|key4\.db|logins\.json)$|(?:^|/)etc/shadow$|/config/sam$",
                        re.IGNORECASE)
_BACKUP_DESTRUCTION = re.compile(r"vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete|"
                                 r"bcdedit(?:\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no|wmic\s+shadowcopy\s+delete|"
                                 r"tmutil\s+delete", re.IGNORECASE)

_CREDENTIAL_OWNERS = {"ssh", "ssh.exe", "scp", "sftp", "ssh-agent", "git", "git.exe", "git-remote-https", "gpg", "gpg-agent",
                      "gpg2", "aws", "aws.exe", "gcloud", "az", "kubectl"}
MASS_CHANGE_FILES = 20
MASS_CHANGE_SECONDS = 120
SENSITIVE_READS = 2


_INTERPRETERS = {"sh", "bash", "dash", "zsh", "python", "python3", "python.exe", "pythonw.exe", "perl", "ruby", "node",
                 "node.exe", "powershell.exe", "pwsh", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "osascript"}


def _cmdline_paths(cmdline: str) -> list[str]:
    tokens = re.findall(r'"([^"]+)"|\'([^\']+)\'|(\S+)', cmdline or "")
    return [next(part for part in token if part) for token in tokens[1:40]]


@lru_cache(maxsize=65536)
def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1].lower() if path else ""


_DRIVE = re.compile(r"^[a-zA-Z]:[\\/]")


@lru_cache(maxsize=65536)
def _norm_path(path: str) -> str:
    path = str(path).strip()
    return path.replace("\\", "/").lower() if _DRIVE.match(path) else path


def _parse_time(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None  # ambiguous local times are refused rather than guessed
    return parsed.timestamp()


@lru_cache(maxsize=65536)
def _public_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_global


def normalise_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Return a cleaned event or None when it lacks the fields a link would need (never padded with guesses)."""
    if not isinstance(raw, dict):
        return None
    kind = raw.get("type")
    when = _parse_time(raw.get("time"))
    event_id = str(raw.get("id") or "").strip()
    if kind not in EVENT_TYPES or when is None or not event_id or len(event_id) > 200:
        return None
    proc = raw.get("process") if isinstance(raw.get("process"), dict) else {}
    pid = proc.get("pid")
    event = {
        "id": event_id, "type": kind, "time": when, "host": str(raw.get("host") or "local")[:120],
        "pid": pid if isinstance(pid, int) and not isinstance(pid, bool) and pid >= 0 else None,
        "ppid": None, "image": _norm_path(proc.get("image") or "")[:1024], "cmdline": str(proc.get("cmdline") or "")[:4096],
        "user": str(proc.get("user") or "")[:200],
        "parent_image": "", "path": "", "new_path": "", "mode": "", "peer": "", "port": None, "rule": "", "severity": "",
    }
    ppid = proc.get("ppid")
    if isinstance(ppid, int) and not isinstance(ppid, bool) and ppid >= 0:
        event["ppid"] = ppid
    parent = raw.get("parent") if isinstance(raw.get("parent"), dict) else {}
    event["parent_image"] = _norm_path(parent.get("image") or "")[:1024]
    file = raw.get("file") if isinstance(raw.get("file"), dict) else {}
    event["path"] = _norm_path(file.get("path") or "")[:4096]
    event["new_path"] = _norm_path(file.get("new_path") or "")[:4096]
    event["mode"] = str(file.get("mode") or "")[:16]
    net = raw.get("net") if isinstance(raw.get("net"), dict) else {}
    event["peer"] = str(net.get("dst_ip") or net.get("domain") or "")[:255]
    port = net.get("dst_port")
    event["port"] = port if isinstance(port, int) and 0 < port < 65536 else None
    alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
    event["rule"] = str(alert.get("rule") or "")[:200]
    event["severity"] = str(alert.get("severity") or "")[:20]
    if kind in FILE_CHANGES | {"file_read"} and not event["path"]:
        return None
    if kind == "file_rename" and not event["new_path"]:
        return None
    if kind == "net_connect" and not event["peer"]:
        return None
    if kind == "process_start" and (event["pid"] is None or not event["image"]):
        return None
    return event


_SYSMON = {1: "process_start", 5: "process_exit", 3: "net_connect", 11: "file_create", 23: "file_delete", 26: "file_delete"}


def from_sysmon(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map Sysmon-style records (EventID, UtcTime, ProcessId, Image, ...) to raw events. Unknown ids are skipped."""
    out = []
    for index, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        kind = _SYSMON.get(rec.get("EventID"))
        if not kind:
            continue
        utc = str(rec.get("UtcTime") or "").strip()
        when = utc.replace(" ", "T") + ("" if utc.endswith("Z") or "+" in utc else "Z") if utc else None
        raw = {"id": str(rec.get("RecordID") or f"sysmon-{index}"), "type": kind, "time": when,
               "host": rec.get("Computer") or "local",
               "process": {"pid": _int(rec.get("ProcessId")), "ppid": _int(rec.get("ParentProcessId")),
                           "image": rec.get("Image") or "", "cmdline": rec.get("CommandLine") or "", "user": rec.get("User") or ""},
               "parent": {"image": rec.get("ParentImage") or ""},
               "file": {"path": rec.get("TargetFilename") or ""},
               "net": {"dst_ip": rec.get("DestinationIp") or "", "dst_port": _int(rec.get("DestinationPort")),
                       "domain": rec.get("DestinationHostname") or ""}}
        out.append(raw)
    return out


_NATIVE_FILE = {"file_added": "file_create", "file_modified": "file_write", "file_missing": "file_delete"}


def from_native_sensor(records: Iterable[dict[str, Any]], host: str = "native") -> list[dict[str, Any]]:
    """Map FIRSTLIGHT native sensor events (satark.native-event.v1) to raw events.

    Process starts carry pid, ppid, executable and command line; connections carry the owning pid when the sensor
    could see it; file-integrity changes carry no process and stay unattributed. A process running with effective
    root for a non-root owner becomes an alert on that process."""
    out: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict) or rec.get("schema") != "satark.native-event.v1":
            continue
        kind, details = rec.get("event_type"), rec.get("details") if isinstance(rec.get("details"), dict) else {}
        when, eid = rec.get("observed_at_unix"), str(rec.get("event_id") or "")
        base = {"id": eid, "time": when, "host": str(rec.get("host") or host)}
        if kind == "process_start":
            image = details.get("executable") or details.get("process") or ""
            out.append({**base, "type": "process_start",
                        "process": {"pid": details.get("pid"), "ppid": details.get("ppid"), "image": image,
                                    "cmdline": details.get("cmdline") or "", "user": str(details.get("uid", ""))}})
            if details.get("privilege_indicator"):
                out.append({**base, "id": eid + ":privilege", "type": "alert", "process": {"pid": details.get("pid")},
                            "alert": {"rule": "Effective root for a non-root owner", "severity": rec.get("severity", "medium")}})
        elif kind == "process_end":
            out.append({**base, "type": "process_exit", "process": {"pid": details.get("pid")}})
        elif kind == "network_connection":
            out.append({**base, "type": "net_connect",
                        "process": {"pid": details.get("pid"), "image": details.get("executable") or ""},
                        "net": {"dst_ip": details.get("remote_ip") or "", "dst_port": details.get("remote_port")}})
        elif kind in _NATIVE_FILE and rec.get("path"):
            out.append({**base, "type": _NATIVE_FILE[kind], "file": {"path": rec["path"]}})
    return out


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@dataclass
class Graph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[dict[str, Any]] = field(default_factory=list)
    unattributed: list[dict[str, Any]] = field(default_factory=list)
    rejected: int = 0

    def node(self, key: str, **attrs: Any) -> str:
        if key not in self.nodes:
            self.nodes[key] = {"id": key, **attrs}
        return key

    def edge(self, src: str, dst: str, relation: str, event: dict[str, Any]) -> None:
        self.edges.append({"src": src, "dst": dst, "relation": relation, "event_id": event["id"], "time": event["time"]})


def build_graph(raw_events: Iterable[dict[str, Any]]) -> Graph:
    """Build the provenance graph. Process identity is (host, pid, start event) so pid reuse cannot merge processes."""
    graph = Graph()
    events = []
    for count, raw in enumerate(raw_events):
        if count >= MAX_EVENTS:
            break
        event = normalise_event(raw)
        if event is None:
            graph.rejected += 1
        else:
            events.append(event)
    events.sort(key=lambda e: (e["time"], e["id"]))
    live: dict[tuple[str, int], str] = {}

    def process_for(event: dict[str, Any]) -> str | None:
        if event["pid"] is None:
            return None
        key = (event["host"], event["pid"])
        current = live.get(key)
        if current and event["image"] and graph.nodes[current]["image"] and graph.nodes[current]["image"] != event["image"]:
            current = None  # same pid, different program: a different process whose start was not recorded
        if not current:
            current = graph.node(f"proc:{event['host']}:{event['pid']}:{event['id']}", kind="process", host=event["host"],
                                 pid=event["pid"], image=event["image"], cmdline=event["cmdline"], user=event["user"],
                                 start_observed=False, first_seen=event["time"])
            live[key] = current
        return current

    for event in events:
        kind = event["type"]
        if kind == "process_start":
            node = graph.node(f"proc:{event['host']}:{event['pid']}:{event['id']}", kind="process", host=event["host"],
                              pid=event["pid"], image=event["image"], cmdline=event["cmdline"], user=event["user"],
                              start_observed=True, first_seen=event["time"])
            if event["ppid"] is not None:
                parent_key = (event["host"], event["ppid"])
                parent = live.get(parent_key)
                if parent and event["parent_image"] and graph.nodes[parent]["image"] and graph.nodes[parent]["image"] != event["parent_image"]:
                    parent = None
                if not parent:
                    parent = graph.node(f"proc:{event['host']}:{event['ppid']}:parent-of-{event['id']}", kind="process",
                                        host=event["host"], pid=event["ppid"], image=event["parent_image"], cmdline="",
                                        user="", start_observed=False, first_seen=event["time"])
                    live.setdefault(parent_key, parent)
                graph.edge(parent, node, "spawned", event)
            live[(event["host"], event["pid"])] = node
            image_file = graph.node(f"file:{event['host']}:{event['image']}", kind="file", host=event["host"], path=event["image"])
            graph.edge(image_file, node, "executed_as", event)
            # An interpreter running a script: link the script only when the command line names a file already in the
            # graph (one some process wrote or read), so the link comes from recorded fields, never from a guess.
            if _basename(event["image"]) in _INTERPRETERS:
                for token in _cmdline_paths(event["cmdline"]):
                    key = f"file:{event['host']}:{_norm_path(token)}"
                    if key in graph.nodes and key != image_file:
                        graph.edge(key, node, "executed_as", event)
            continue
        actor = process_for(event)
        if kind == "process_exit":
            if actor:
                live.pop((event["host"], event["pid"]), None)
            continue
        if kind == "alert":
            alert = graph.node(f"alert:{event['id']}", kind="alert", rule=event["rule"], severity=event["severity"], time=event["time"])
            target = actor or (graph.node(f"file:{event['host']}:{event['path']}", kind="file", host=event["host"], path=event["path"])
                               if event["path"] else None)
            if target:
                graph.edge(alert, target, "alerted_on", event)
            else:
                graph.unattributed.append(event)
            continue
        if kind == "net_connect":
            peer = graph.node(f"net:{event['peer']}:{event['port'] or ''}", kind="network", peer=event["peer"], port=event["port"],
                              public=_public_ip(event["peer"]) or not re.match(r"^[\d.:a-f]+$", event["peer"], re.I))
            if actor:
                graph.edge(actor, peer, "connected", event)
            else:
                graph.unattributed.append(event)
            continue
        target = graph.node(f"file:{event['host']}:{event['path']}", kind="file", host=event["host"], path=event["path"])
        if not actor:
            graph.unattributed.append(event)  # e.g. a file-integrity change with no process: recorded, not attributed
            continue
        relation = {"file_create": "wrote", "file_write": "wrote", "file_read": "read", "file_delete": "deleted",
                    "file_chmod": "changed_permissions", "file_rename": "renamed"}[kind]
        graph.edge(actor, target, relation, event)
        if kind == "file_rename":
            renamed = graph.node(f"file:{event['host']}:{event['new_path']}", kind="file", host=event["host"], path=event["new_path"])
            graph.edge(actor, renamed, "renamed_to", event)
    return graph


# ---------------------------------------------------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------------------------------------------------

def _children(graph: Graph) -> dict[str, list[str]]:
    kids: dict[str, list[str]] = {}
    for edge in graph.edges:
        if edge["relation"] == "spawned":
            kids.setdefault(edge["src"], []).append(edge["dst"])
    return kids


def _parents(graph: Graph) -> dict[str, str]:
    return {edge["dst"]: edge["src"] for edge in graph.edges if edge["relation"] == "spawned"}


def _lineage(graph: Graph, node: str, parents: dict[str, str]) -> list[str]:
    chain, seen = [node], {node}
    while chain[-1] in parents and parents[chain[-1]] not in seen and len(chain) < 64:
        chain.append(parents[chain[-1]])
        seen.add(chain[-1])
    return chain


def _descendants(node: str, kids: dict[str, list[str]]) -> set[str]:
    out, stack = set(), [node]
    while stack and len(out) < 10_000:
        current = stack.pop()
        for child in kids.get(current, []):
            if child not in out:
                out.add(child)
                stack.append(child)
    return out


def _max_distinct_in_window(changes: list[dict[str, Any]], seconds: float) -> int:
    """Largest number of distinct targets changed within any `seconds` window (sliding window, linear)."""
    counts: dict[str, int] = {}
    best = start = 0
    for end, edge in enumerate(changes):
        counts[edge["dst"]] = counts.get(edge["dst"], 0) + 1
        while edge["time"] - changes[start]["time"] > seconds:
            old = changes[start]["dst"]
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            start += 1
        best = max(best, len(counts))
    return best


def _name(graph: Graph, node: str) -> str:
    return _basename(graph.nodes[node].get("image", "")) or "pid " + str(graph.nodes[node].get("pid"))


def _out(graph: Graph, node: str, relations: set[str]) -> list[dict[str, Any]]:
    index = getattr(graph, "_out_index", None)
    if index is None or getattr(graph, "_out_index_size", -1) != len(graph.edges):
        index = {}
        for edge in graph.edges:
            index.setdefault(edge["src"], []).append(edge)
        graph._out_index, graph._out_index_size = index, len(graph.edges)
    return [edge for edge in index.get(node, ()) if edge["relation"] in relations]


def analyse(graph: Graph) -> dict[str, Any]:
    """Find suspicious relationships, group them into chains and report affected resources with evidence."""
    parents, kids = _parents(graph), _children(graph)
    processes = [key for key, node in graph.nodes.items() if node["kind"] == "process"]
    findings: list[dict[str, Any]] = []

    def finding(code: str, title: str, strength: str, nodes: list[str], edges: list[dict[str, Any]], explanation: str) -> None:
        findings.append({"code": code, "title": title, "strength": strength, "nodes": sorted(set(nodes)),
                         "evidence": sorted({edge["event_id"] for edge in edges}), "explanation": explanation})

    untrusted = set()
    for proc in processes:
        lineage = _lineage(graph, proc, parents)
        names = [_name(graph, item) for item in lineage]
        if any(name in _UNTRUSTED_ORIGINS for name in names[1:]):
            untrusted.add(proc)

    # 1. A document, mail or browser process starting a shell or script host.
    for edge in graph.edges:
        if edge["relation"] != "spawned":
            continue
        parent, child = _name(graph, edge["src"]), _name(graph, edge["dst"])
        if parent in _UNTRUSTED_ORIGINS and child in _SHELLS:
            finding("UNTRUSTED_ORIGIN_SHELL", f"{parent} started {child}", "medium", [edge["src"], edge["dst"]], [edge],
                    f"A document, mail or browser program ({parent}) started a command shell or script host ({child}). "
                    "Genuine programs rarely do this; it is how malicious documents and drive-by downloads begin.")

    merged: dict[tuple[str, str, str], dict[str, Any]] = {}

    # 2. A file written, then started as a program, where the writer is untrusted, networked or the file is in temp.
    writes = {}
    for edge in graph.edges:
        if edge["relation"] == "wrote":
            writes.setdefault(edge["dst"], []).append(edge)
    for edge in graph.edges:
        if edge["relation"] != "executed_as" or edge["src"] not in writes:
            continue
        for write in writes[edge["src"]]:
            if write["time"] > edge["time"]:
                continue
            writer = write["src"]
            networked = [e for e in _out(graph, writer, {"connected"}) if graph.nodes[e["dst"]].get("public") and e["time"] <= write["time"]]
            path = graph.nodes[edge["src"]]["path"]
            reasons = []
            if writer in untrusted or _name(graph, writer) in _UNTRUSTED_ORIGINS:
                reasons.append("the writer descends from a document, mail or browser program")
            if networked:
                reasons.append("the writer connected to an outside address before writing it")
            if _TEMP_OR_DOWNLOAD.search(path):
                reasons.append("it was written to a temporary or downloads folder")
            if reasons:
                key = ("WRITE_THEN_EXECUTE", writer, edge["src"])
                existing = merged.get(key)
                if existing:  # the same file run again (or via a launcher stub): one finding, more evidence
                    existing["nodes"] = sorted(set(existing["nodes"]) | {edge["dst"]})
                    existing["evidence"] = sorted(set(existing["evidence"]) | {edge["event_id"]})
                    continue
                finding("WRITE_THEN_EXECUTE", f"{_name(graph, writer)} wrote {_basename(path)}, which was then run", "high",
                        [writer, edge["src"], edge["dst"]], [write, edge, *networked],
                        f"{path} was created by {_name(graph, writer)} and later started as a program; " + "; ".join(reasons) + ".")
                merged[key] = findings[-1]

    # 3. Persistence written by something other than a package manager.
    for edge in graph.edges:
        if edge["relation"] in {"wrote", "renamed_to", "changed_permissions"}:
            path = graph.nodes[edge["dst"]].get("path", "")
            writer = _name(graph, edge["src"])
            if _PERSISTENCE.search(path) and writer not in _PACKAGE_MANAGERS:
                lineage_names = {_name(graph, item) for item in _lineage(graph, edge["src"], parents)}
                if lineage_names & _PACKAGE_MANAGERS:
                    continue
                finding("PERSISTENCE_WRITE", f"{writer} changed a start-up location", "high" if edge["src"] in untrusted else "medium",
                        [edge["src"], edge["dst"]], [edge],
                        f"{writer} changed {path}, which makes a program run again at login, boot or on a schedule. "
                        "Package managers do this during updates; other programs rarely need to.")

    # 4. Mass change: one process tree changing many files quickly. Reported once, at the highest tree that qualifies.
    mass: dict[str, tuple[set[str], list[dict[str, Any]], int]] = {}
    for proc in processes:
        if _name(graph, proc) in _PACKAGE_MANAGERS | _SYSTEM_ROOTS:
            continue
        tree = _descendants(proc, kids) | {proc}
        # A rename is one changed file (its old name), not two.
        changes = sorted((e for node in sorted(tree) for e in _out(graph, node, {"wrote", "deleted", "renamed"})),
                         key=lambda e: (e["time"], e["event_id"]))
        files = {e["dst"] for e in changes}
        if len(files) < MASS_CHANGE_FILES:
            continue
        burst = _max_distinct_in_window(changes, MASS_CHANGE_SECONDS) >= MASS_CHANGE_FILES
        if burst:
            renamed = len({e["dst"] for e in changes if e["relation"] == "renamed"})
            mass[proc] = (files, changes, renamed)
    for proc, (files, changes, renamed) in mass.items():
        if parents.get(proc) in mass:
            continue
        finding("MASS_FILE_CHANGE", f"{_name(graph, proc)} changed {len(files)} files in under {MASS_CHANGE_SECONDS} s",
                "high" if renamed >= MASS_CHANGE_FILES // 2 else "medium", [proc, *files], changes[:200],
                f"One process tree changed {len(files)} files within {MASS_CHANGE_SECONDS} seconds"
                + (f", renaming {renamed} of them to new names" if renamed else "")
                + ". Ransomware and wipers behave like this; so can sync and backup tools, so check the program.")

    # 5. Sensitive files read, then an outside connection. Programs whose job is to use these keys are excluded.
    for proc in processes:
        if _name(graph, proc) in _CREDENTIAL_OWNERS:
            continue
        reads = [e for e in _out(graph, proc, {"read"}) if _SENSITIVE.search(graph.nodes[e["dst"]]["path"])]
        if len(reads) < SENSITIVE_READS:
            continue
        last_read = max(e["time"] for e in reads)
        sends = [e for e in _out(graph, proc, {"connected"}) if graph.nodes[e["dst"]].get("public") and e["time"] >= last_read]
        if sends:
            finding("SENSITIVE_READ_THEN_SEND", f"{_name(graph, proc)} read secrets then connected out", "high",
                    [proc, *(e["dst"] for e in reads + sends)], reads + sends,
                    f"{_name(graph, proc)} read {len(reads)} credential or key files and then connected to "
                    f"{graph.nodes[sends[0]['dst']]['peer']}. This is the shape of credential theft.")

    # 6. Recovery points destroyed.
    for proc in processes:
        cmd = graph.nodes[proc].get("cmdline", "")
        if _BACKUP_DESTRUCTION.search(cmd):
            edge = next((e for e in graph.edges if e["dst"] == proc and e["relation"] == "spawned"), None)
            finding("RECOVERY_DESTRUCTION", f"{_name(graph, proc)} deleted backups or recovery points", "high", [proc],
                    [edge] if edge else [], f"The command line `{cmd[:160]}` removes shadow copies, backups or recovery settings.")

    # 7. Alerts attach to what they name.
    for edge in graph.edges:
        if edge["relation"] == "alerted_on":
            alert = graph.nodes[edge["src"]]
            finding("ALERT", f"Alert: {alert['rule'] or 'unnamed'}", "medium" if alert["severity"] in {"high", "critical"} else "low",
                    [edge["src"], edge["dst"]], [edge], "A detector raised an alert on this entity.")

    chains = _chains(graph, findings, parents, kids)
    notable = []
    for event in graph.unattributed:  # changes nobody can be blamed for yet, but which matter on their own
        path = event.get("path", "")
        if path and (_PERSISTENCE.search(path) or _SENSITIVE.search(path)):
            notable.append({"event_id": event["id"], "type": event["type"], "path": path,
                            "why": "start-up location" if _PERSISTENCE.search(path) else "credential or key file",
                            "time": datetime.fromtimestamp(event["time"], timezone.utc).isoformat()})
    return {"findings": findings, "chains": chains, "nodes": len(graph.nodes), "edges": len(graph.edges),
            "unattributed_events": len(graph.unattributed), "unattributed_notable": notable[:200],
            "rejected_events": graph.rejected}


def _chains(graph: Graph, findings: list[dict[str, Any]], parents: dict[str, str], kids: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Group findings by process lineage; report root, timeline, affected resources and a confidence with reasons."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        procs = [n for n in item["nodes"] if graph.nodes.get(n, {}).get("kind") == "process"]
        if not procs:
            continue
        roots = set()
        for proc in procs:
            lineage = _lineage(graph, proc, parents)
            trimmed = [n for n in lineage if _name(graph, n) not in _SYSTEM_ROOTS] or lineage[:1]
            roots.add(trimmed[-1])
        root = sorted(roots, key=lambda n: (graph.nodes[n]["first_seen"], n))[0]
        groups.setdefault(root, []).append(item)
    chains = []
    for root, items in groups.items():
        members = _descendants(root, kids) | {root}
        edges = [e for e in graph.edges if e["src"] in members or e["dst"] in members]
        affected = {"files_changed": set(), "files_deleted": set(), "files_read": set(), "programs_run": set(),
                    "network_peers": set(), "startup_locations": set()}
        for edge in edges:
            if edge["src"] not in members:
                if edge["relation"] == "executed_as":
                    affected["programs_run"].add(graph.nodes[edge["src"]]["path"])
                continue
            dst = graph.nodes[edge["dst"]]
            if edge["relation"] in {"wrote", "renamed", "renamed_to", "changed_permissions"}:
                affected["files_changed"].add(dst["path"])
                if _PERSISTENCE.search(dst["path"]):
                    affected["startup_locations"].add(dst["path"])
            elif edge["relation"] == "deleted":
                affected["files_deleted"].add(dst["path"])
            elif edge["relation"] == "read":
                affected["files_read"].add(dst["path"])
            elif edge["relation"] == "connected":
                affected["network_peers"].add(dst["peer"] + (f":{dst['port']}" if dst.get("port") else ""))
        kinds = {item["code"] for item in items if item["code"] != "ALERT"}
        strong = [item for item in items if item["strength"] == "high"]
        if len(kinds) >= 2 and strong:
            confidence, why = "high", f"{len(kinds)} different kinds of suspicious behaviour in one process tree, at least one strong"
        elif strong or len(kinds) >= 2:
            confidence, why = "medium", "one strong sign, or two weaker kinds together"
        else:
            confidence, why = "low", "a single weaker sign"
        timeline = [{"time": datetime.fromtimestamp(e["time"], timezone.utc).isoformat(), "event_id": e["event_id"],
                     "what": _describe(graph, e)} for e in sorted(edges, key=lambda e: (e["time"], e["event_id"]))[:500]]
        chains.append({
            "root": root, "root_program": graph.nodes[root].get("image", ""),
            "root_start_observed": graph.nodes[root].get("start_observed", False),
            "processes": sorted(members), "findings": items, "confidence": confidence, "confidence_reason": why,
            "affected": {key: sorted(value) for key, value in affected.items()},
            "timeline": timeline, "evidence": sorted({ev for item in items for ev in item["evidence"]}),
            "note": "The root is the earliest recorded non-system ancestor; earlier activity may not have been collected.",
        })
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(chains, key=lambda c: (order[c["confidence"]], -len(c["findings"])))


def _describe(graph: Graph, edge: dict[str, Any]) -> str:
    src, dst = graph.nodes[edge["src"]], graph.nodes[edge["dst"]]
    label = lambda n: _basename(n.get("image", "")) + f" (pid {n.get('pid')})" if n["kind"] == "process" else n.get("path") or n.get("peer") or n.get("rule", "")
    verbs = {"spawned": "started", "executed_as": "was run as", "wrote": "wrote", "read": "read", "deleted": "deleted",
             "renamed": "renamed", "renamed_to": "renamed a file to", "changed_permissions": "changed permissions of",
             "connected": "connected to", "alerted_on": "alert raised on"}
    return f"{label(src)} {verbs.get(edge['relation'], edge['relation'])} {label(dst)}"


def reconstruct(raw_events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Convenience: build the graph and analyse it in one call."""
    graph = build_graph(raw_events)
    result = analyse(graph)
    result["graph"] = graph
    return result
