"""Causal investigation to verified recovery: the offline workflow that ties FIRSTLIGHT and File Guard together.

1. Reconstruct the attack chain from recorded events (firstlight_provenance).
2. Map the chain's affected files onto a folder File Guard protects.
3. Make a recovery plan from the newest trusted snapshot taken before the incident (file_guard.recovery).
4. Apply it only with an approval token for that exact plan; verify the result.
5. Propose the smallest intervention and durable rules (firstlight_prevention), kept for a person to approve.
6. Record the investigation, rules and recovery in the local threat memory (firstlight_threat_memory).

No step uploads anything or calls an outside service, and nothing destructive happens without approval.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Iterable

from file_guard.recovery import SnapshotStore
from firstlight_prevention import plan as prevention_plan
from firstlight_prevention import rule_proposals
from firstlight_provenance import _norm_path, analyse, build_graph
from firstlight_threat_memory import ThreatMemory


def _posix_key(path: str) -> str:
    norm = _norm_path(path).replace("\\", "/")
    return norm.lower() if os.name == "nt" or path[1:3] in {":\\", ":/"} else norm


def affected_in_folder(chain: dict[str, Any], root: Path, known: Iterable[str]) -> list[str]:
    """The chain's changed, deleted and renamed files that lie inside `root`, as File Guard relative paths.

    `known` are the relative paths File Guard knows (snapshot and current files); matching is exact, except that on
    Windows paths compare without case, as the file system does."""
    prefix = _posix_key(str(Path(root).resolve())).rstrip("/") + "/"
    by_key = {}
    for rel in known:
        by_key[(prefix + rel).lower() if os.name == "nt" else prefix + rel] = rel
    out = set()
    for path in chain["affected"]["files_changed"] + chain["affected"]["files_deleted"]:
        key = _posix_key(path)
        if key.startswith(prefix) and key in by_key:
            out.add(by_key[key])
    return sorted(out)


def investigate(events: list[dict[str, Any]]) -> dict[str, Any]:
    graph = build_graph(events)
    result = analyse(graph)
    result["graph"] = graph
    return result


def recovery_for_chain(store: SnapshotStore, root: Path, chain: dict[str, Any], incident_time: float | None) -> dict[str, Any]:
    points = store.recovery_points()["points"]
    known = set()
    for point in points:
        known |= set(point["files"])
    known |= {p.relative_to(Path(root).resolve()).as_posix() for p in Path(root).resolve().rglob("*") if p.is_file()}
    affected = affected_in_folder(chain, root, known)
    return store.plan(root, affected=affected, before=incident_time)


def respond(events: list[dict[str, Any]], store: SnapshotStore, root: Path, memory: ThreatMemory | None = None,
            approve: Any = None) -> dict[str, Any]:
    """Run the whole workflow. `approve(plan) -> bool` is asked before anything is restored (default: never)."""
    investigation = investigate(events)
    if not investigation["chains"]:
        return {"investigation": investigation, "chain": None, "plan": None, "applied": None, "prevention": None}
    chain = investigation["chains"][0]
    graph = investigation["graph"]
    first_suspicious = min((e["time"] for e in graph.edges if e["event_id"] in set(chain["evidence"])), default=None)
    plan = recovery_for_chain(store, root, chain, first_suspicious)
    applied = None
    if plan["actions"] and approve is not None and approve(plan):
        applied = store.apply(plan, store.approve(plan))
    prevention = prevention_plan(graph, chain)
    proposals = rule_proposals(prevention)
    if memory is not None:
        memory.remember_events(events)
        memory.remember_investigation(chain)
        for rule in proposals:
            memory.propose_rule(rule, source="causal investigation")
        if applied:
            memory.remember_recovery(plan, applied)
    return {"investigation": investigation, "chain": chain, "plan": plan, "applied": applied,
            "prevention": prevention, "rule_proposals": proposals}
