"""Smallest practical intervention for a reconstructed attack chain.

Given a provenance graph and one chain from firstlight_provenance, list the restrictive actions that would cut the
chain's suspicious relationships, estimate what each would also disturb, and choose the cheapest set that covers
every suspicious relationship (greedy weighted set cover, which is near-optimal for this size and easy to explain).

Nothing here runs anything. Each proposal is either one of the existing approval-gated endpoint actions (carried out
only by the separate root daemon after a person approves it on the server) or a rule proposal that waits in the
threat memory until a person approves it. The planner itself needs no privileges.
"""
from __future__ import annotations

import posixpath
from typing import Any

from firstlight_endpoint_policy import KILL_PROCESS, PROTECTED_PROCESS_NAMES, QUARANTINE_FILE
from firstlight_provenance import Graph, _PACKAGE_MANAGERS, _SYSTEM_ROOTS, _basename

BLOCK_IP = "native.block_ip"
RULE = "rule_proposal"

# Disruption weights: a relative cost of the side effects, not a probability.
COST = {"quarantine_file": 1.0, "block_peer": 1.5, "kill_process_tree": 2.0, "deny_write_dir": 3.0,
        "deny_execute_dir": 3.0, "isolate_host": 50.0}


def _proc_name(graph: Graph, node: str) -> str:
    return _basename(graph.nodes[node].get("image", ""))


def candidates(graph: Graph, chain: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
    """Return (candidate interventions, ids of the suspicious relationships to cut)."""
    members = set(chain["processes"])
    targets = {ev for finding in chain["findings"] for ev in finding["evidence"]}
    chain_edges = [e for e in graph.edges if e["event_id"] in targets]
    out: list[dict[str, Any]] = []

    # Terminate a process tree: cuts everything the tree did after it started. Never for system or protected programs.
    for proc in sorted(members):
        name = _proc_name(graph, proc)
        if name in _SYSTEM_ROOTS or name in PROTECTED_PROCESS_NAMES or name in _PACKAGE_MANAGERS:
            continue
        subtree = _subtree(graph, proc)
        covered = {e["event_id"] for e in chain_edges if e["src"] in subtree or e["dst"] in subtree}
        if covered:
            out.append({"kind": "kill_process_tree", "action": KILL_PROCESS, "target": proc, "program": graph.nodes[proc]["image"],
                        "pid": graph.nodes[proc]["pid"], "covers": covered, "cost": COST["kill_process_tree"] + 0.25 * (len(subtree) - 1),
                        "side_effects": f"stops {len(subtree)} process(es); unsaved work in them is lost",
                        "requires": "the process is still running; the daemon checks its start time so a reused PID is never hit",
                        "durable": False})

    # Quarantine a program the chain itself wrote and then ran: prevents it running again. Programs that were already
    # on the machine (a shell, an interpreter, an office suite) are never quarantined; stopping their use is a rule.
    dropped_any = {e["dst"] for e in graph.edges if e["relation"] in {"wrote", "renamed_to"} and e["src"] in members}
    persistence_files = {n for f in chain["findings"] if f["code"] == "PERSISTENCE_WRITE" for n in f["nodes"]
                         if graph.nodes.get(n, {}).get("kind") == "file"}
    dropped = dropped_any
    for edge in chain_edges:
        if edge["relation"] == "executed_as" and edge["src"] in dropped:
            path = graph.nodes[edge["src"]]["path"]
            covered = {e["event_id"] for e in chain_edges if e["src"] == edge["src"] or e["dst"] == edge["src"]
                       or (e["relation"] == "executed_as" and e["src"] == edge["src"])}
            covered |= {e["event_id"] for e in chain_edges if e["src"] == edge["dst"]}
            # Removing the program does not remove a start-up entry it wrote; that needs its own lasting action.
            covered -= {e["event_id"] for e in chain_edges if e["dst"] in persistence_files}
            out.append({"kind": "quarantine_file", "action": QUARANTINE_FILE, "target": path, "origin": "dropped_program", "covers": covered,
                        "cost": COST["quarantine_file"], "side_effects": "the file is moved to a root-only quarantine; it can be restored",
                        "requires": "the file's current SHA-256, so a different file at that path is never moved"})

    # Quarantine a start-up entry the chain wrote, so the program does not come back at the next login or boot.
    for finding in chain["findings"]:
        if finding["code"] != "PERSISTENCE_WRITE":
            continue
        for node in finding["nodes"]:
            if graph.nodes.get(node, {}).get("kind") == "file" and node in dropped_any:
                covered = {e["event_id"] for e in chain_edges if e["dst"] == node}
                writers = sorted({_proc_name(graph, e["src"]) for e in chain_edges if e["dst"] == node})
                out.append({"kind": "quarantine_file", "action": QUARANTINE_FILE, "target": graph.nodes[node]["path"],
                            "origin": "startup_entry", "programs": writers, "covers": covered, "cost": COST["quarantine_file"],
                            "side_effects": "the start-up entry is moved to a root-only quarantine; it can be restored",
                            "requires": "the file's current SHA-256, so a different file at that path is never moved"})

    # Block an outside peer the chain talked to.
    for edge in chain_edges:
        node = graph.nodes.get(edge["dst"], {})
        if edge["relation"] == "connected" and node.get("public"):
            covered = {e["event_id"] for e in chain_edges if e["dst"] == edge["dst"]}
            out.append({"kind": "block_peer", "action": BLOCK_IP, "target": node["peer"], "covers": covered,
                        "cost": COST["block_peer"], "side_effects": f"no program on this host can reach {node['peer']}",
                        "requires": "an IP address (a domain must be resolved and reviewed first)"})

    # Protect a directory: deny writes or execution there by the chain's programs.
    by_dir: dict[tuple[str, str], set[str]] = {}
    for edge in chain_edges:
        if edge["relation"] in {"wrote", "renamed_to", "deleted", "changed_permissions"}:
            directory = posixpath.dirname(graph.nodes[edge["dst"]]["path"])
            by_dir.setdefault(("deny_write_dir", directory), set()).add(edge["event_id"])
        if edge["relation"] == "executed_as":
            directory = posixpath.dirname(graph.nodes[edge["src"]]["path"])
            by_dir.setdefault(("deny_execute_dir", directory), set()).add(edge["event_id"])
    for (kind, directory), covered in by_dir.items():
        if directory in {"", "/"}:
            continue
        programs = sorted({_proc_name(graph, e["src"]) for e in chain_edges if e["event_id"] in covered and e["src"] in graph.nodes
                           and graph.nodes[e["src"]]["kind"] == "process"})
        out.append({"kind": kind, "action": RULE, "target": directory, "programs": programs, "covers": covered,
                    "cost": COST[kind], "side_effects": ("these programs can no longer write in " if kind == "deny_write_dir"
                                                         else "nothing can be started from ") + directory,
                    "requires": "a person approves the rule; it is enforced only where the host supports it"})

    # Last resort.
    out.append({"kind": "isolate_host", "action": RULE, "target": chain.get("root", ""), "covers": set(targets),
                "cost": COST["isolate_host"], "side_effects": "the whole machine loses network access except to SATARK",
                "requires": "a person approves it; use only when nothing narrower is enough"})
    return out, targets


def _subtree(graph: Graph, root: str) -> set[str]:
    kids: dict[str, list[str]] = {}
    for edge in graph.edges:
        if edge["relation"] == "spawned":
            kids.setdefault(edge["src"], []).append(edge["dst"])
    seen, stack = {root}, [root]
    while stack:
        for child in kids.get(stack.pop(), []):
            if child not in seen:
                seen.add(child)
                stack.append(child)
    return seen


def _greedy(options: list[dict[str, Any]], universe: set[str], chosen: list[dict[str, Any]]) -> set[str]:
    uncovered = set(universe)
    for option in chosen:
        uncovered -= option["covers"]
    while uncovered:
        best = min((o for o in options if o["covers"] & uncovered),
                   key=lambda o: (o["cost"] / len(o["covers"] & uncovered), o["cost"]), default=None)
        if best is None:
            break
        chosen.append(best)
        uncovered -= best["covers"]
    return uncovered


def plan(graph: Graph, chain: dict[str, Any]) -> dict[str, Any]:
    """Choose the cheapest set of interventions that covers every suspicious relationship in the chain.

    Relationships that would recur by themselves (a dropped program, a start-up entry) must be covered by a lasting
    action (quarantine or an approved rule); stopping a process only ends the current run."""
    options, targets = candidates(graph, chain)
    lasting = {ev for f in chain["findings"] if f["code"] in {"WRITE_THEN_EXECUTE", "PERSISTENCE_WRITE"} for ev in f["evidence"]}
    chosen: list[dict[str, Any]] = []
    uncovered = _greedy([o for o in options if o.get("durable", True)], lasting, chosen)
    uncovered |= _greedy(options, targets, chosen)
    # Drop any choice whose relationships are all covered by the others (and, for lasting ones, by lasting others).
    for option in list(reversed(chosen)):
        others = [o for o in chosen if o is not option]
        rest = set().union(*(o["covers"] for o in others)) if others else set()
        rest_lasting = set().union(*(o["covers"] for o in others if o.get("durable", True))) if others else set()
        if option["covers"] & targets <= rest and option["covers"] & lasting <= rest_lasting:
            chosen.remove(option)
    total = sum(o["cost"] for o in chosen)
    def public(option: dict[str, Any]) -> dict[str, Any]:
        return {k: (sorted(v) if isinstance(v, set) else v) for k, v in option.items()}
    return {"chosen": [public(o) for o in chosen], "alternatives": [public(o) for o in options if o not in chosen],
            "uncovered": sorted(uncovered), "total_cost": round(total, 2),
            "note": "Proposals only. Endpoint actions run through the approval-gated root daemon; rule proposals wait "
                    "in the threat memory until a person approves them."}


def rule_proposals(prevention: dict[str, Any]) -> list[dict[str, Any]]:
    """Turn the chosen interventions into durable rules for the threat memory (status 'proposed')."""
    rules = []
    for option in prevention["chosen"]:
        if option["kind"] in {"deny_write_dir", "deny_execute_dir"}:
            rules.append({"kind": option["kind"], "path_prefix": option["target"].rstrip("/") + "/",
                          "programs": option.get("programs", []), "why": option["side_effects"]})
        elif option["kind"] == "quarantine_file" and option.get("origin") == "startup_entry":
            rules.append({"kind": "deny_write_dir", "path_prefix": posixpath.dirname(option["target"]).rstrip("/") + "/",
                          "programs": option.get("programs", []), "why": "the attack added a start-up entry here"})
        elif option["kind"] == "quarantine_file":
            rules.append({"kind": "deny_execute_file", "path": option["target"], "why": "program dropped and run during the attack"})
        elif option["kind"] == "block_peer":
            rules.append({"kind": "block_peer", "peer": option["target"], "why": "contacted during the attack"})
    return rules
