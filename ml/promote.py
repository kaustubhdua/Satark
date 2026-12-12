#!/usr/bin/env python3
"""Model promotion gate: a trained candidate never replaces a production model by itself.

  python ml/promote.py check    --candidate ml/candidates/x.json --task email-phishing
  python ml/promote.py promote  --candidate ml/candidates/x.json --task email-phishing --name satark-email-v3
                                --version 3.0.0 --reviewer "Name" --note "why" [--ack-high-metric "leakage review"]
                                [--allow-regression "reason"] [--apply]
  python ml/promote.py rollback --task email-phishing --reviewer "Name" [--apply]

Without --apply the gate reports what it would do and changes nothing. With --apply it copies the
artifact to ml/models/ and web/src/lib/models/, rewrites both registries identically, archives the
superseded artifact under ml/models/archive/ so rollback works, and appends an audit record to
ml/models/promotions.jsonl. The gate cannot establish that a dataset is free of leakage or that a
licence is right; it checks the declared evidence and blocks what is missing or suspicious.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "ml" / "models"
WEB_MODELS = ROOT / "web" / "src" / "lib" / "models"
ARCHIVE = MODELS / "archive"
LOG = MODELS / "promotions.jsonl"
MAX_HIGH_FPR = 0.06
AUC_DROP_ALLOWED = 0.01
RECALL_DROP_ALLOWED = 0.02
SUSPICIOUS_AUC = 0.995
SUSPICIOUS_PRECISION = 0.995
LICENCE_MARKERS = ("cc by", "cc0", "apache-2.0", "mit", "bsd", "public domain", "odbl", "cc-by", "gpl", "lgpl", "mpl")
DISALLOWED_SOURCE_NOTES = ("unverified", "unknown licence", "no documented licen")


class GateError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_registry(path: Path | None = None) -> dict:
    return json.loads((path or MODELS / "registry.json").read_text(encoding="utf-8"))


def _high(metrics: dict) -> dict:
    return metrics.get("at_high_threshold") or {}


def _recall(metrics: dict):
    return _high(metrics).get("recall")


def check_candidate(candidate: dict, current: dict | None, current_model: dict | None = None,
                    allow_regression: str = "", ack_high_metric: str = "") -> dict:
    """Return {"blockers": [...], "warnings": [...], "facts": {...}}. Blockers stop promotion."""
    blockers: list[str] = []
    warnings: list[str] = []
    training = candidate.get("training") if isinstance(candidate.get("training"), dict) else {}
    metrics = candidate.get("metrics") if isinstance(candidate.get("metrics"), dict) else {}
    thresholds = candidate.get("thresholds") if isinstance(candidate.get("thresholds"), dict) else {}

    if not candidate.get("name") or not candidate.get("kind"):
        blockers.append("artifact lacks name or kind")
    if not (training.get("source") or training.get("phishing_source")):
        blockers.append("training.source (dataset provenance) is missing")
    if not (training.get("split") or training.get("split_method")):
        blockers.append("training.split is missing, so the evaluation method is unknown")
    if not any("sha256" in key for key in training):
        blockers.append("no dataset SHA-256 is recorded")
    licence_text = " ".join(str(training.get(key, "")) for key in ("license_policy", "source", "benign_source", "phishing_source")).lower()
    if not any(marker in licence_text for marker in LICENCE_MARKERS):
        blockers.append("no recognised open licence is named for the training data")
    if any(note in licence_text for note in DISALLOWED_SOURCE_NOTES):
        blockers.append("training data is described as having an unverified or undocumented licence")
    split_text = json.dumps(training.get("split") or training.get("split_method") or "").lower()
    if not any(word in split_text for word in ("dedup", "disjoint", "group", "duplicate")):
        warnings.append("the split description does not mention de-duplication or group-disjointness; leakage is not ruled out")
    if "elevated" not in thresholds or "high" not in thresholds or thresholds["elevated"] > thresholds["high"]:
        blockers.append("thresholds must contain elevated <= high")
    high = _high(metrics)
    fpr = high.get("false_positive_rate")
    auc = metrics.get("test_roc_auc")
    if not isinstance(fpr, (int, float)) or not isinstance(auc, (int, float)):
        blockers.append("held-out metrics (test_roc_auc and at_high_threshold.false_positive_rate) are missing")
    else:
        if fpr > MAX_HIGH_FPR:
            blockers.append(f"false-positive rate at the high threshold is {fpr:.4f} (limit {MAX_HIGH_FPR})")
        precision = high.get("precision", high.get("precision_at_balanced_prior"))
        if (auc >= SUSPICIOUS_AUC or (isinstance(precision, (int, float)) and precision >= SUSPICIOUS_PRECISION)) and not ack_high_metric.strip():
            blockers.append("metrics are suspiciously high; a written leakage review must be passed with --ack-high-metric")
    if current is not None and current_model is not None:
        old_metrics = current_model.get("metrics") or {}
        old_auc, old_recall, new_recall = old_metrics.get("test_roc_auc"), _recall(old_metrics), _recall(metrics)
        regressions = []
        if isinstance(old_auc, (int, float)) and isinstance(auc, (int, float)) and auc < old_auc - AUC_DROP_ALLOWED:
            regressions.append(f"ROC AUC fell from {old_auc:.4f} to {auc:.4f}")
        if isinstance(old_recall, (int, float)) and isinstance(new_recall, (int, float)) and new_recall < old_recall - RECALL_DROP_ALLOWED:
            regressions.append(f"recall at the high threshold fell from {old_recall:.4f} to {new_recall:.4f}")
        if regressions and not allow_regression.strip():
            blockers.append("regression against production: " + "; ".join(regressions) + " (pass --allow-regression with a reason to override)")
        elif regressions:
            warnings.append("regression accepted: " + "; ".join(regressions))
        if training.get("split") == (current_model.get("training") or {}).get("split") and not (
                training.get("dataset_sha256") or training.get("file_sha256")) :
            warnings.append("comparison with production assumes the same held-out split; no dataset hash to confirm it")
    return {"blockers": blockers, "warnings": warnings,
            "facts": {"roc_auc": auc, "fpr_high": fpr, "recall_high": _recall(metrics)}}


def _entry_for(registry: dict, task: str, status: str = "production") -> dict | None:
    return next((m for m in registry["models"] if m["task"] == task and m["status"] == status), None)


def promote(candidate_path: Path, task: str, name: str, version: str, reviewer: str, note: str,
            apply: bool = False, allow_regression: str = "", ack_high_metric: str = "",
            models_dir: Path = MODELS, web_dir: Path = WEB_MODELS, now: int | None = None) -> dict:
    if not reviewer.strip() or not note.strip():
        raise GateError("a named reviewer and a promotion note are required")
    registry_path = models_dir / "registry.json"
    registry = load_registry(registry_path)
    data = Path(candidate_path).read_bytes()
    candidate = json.loads(data)
    current = _entry_for(registry, task)
    current_model = json.loads((models_dir.parent.parent / current["artifact"]).read_text(encoding="utf-8")) if current and current.get("artifact") and (models_dir.parent.parent / current["artifact"]).is_file() else None
    report = check_candidate(candidate, current, current_model, allow_regression, ack_high_metric)
    if any(entry["name"] == name for entry in registry["models"]):
        report["blockers"].append(f"model name {name} already exists in the registry")
    if candidate.get("name") != name:
        report["blockers"].append("artifact name must equal --name")
    if report["blockers"]:
        raise GateError("promotion blocked: " + " | ".join(report["blockers"]))
    result = {"applied": False, "report": report, "name": name, "task": task, "supersedes": current["name"] if current else None}
    if not apply:
        return result
    artifact_name = f"{name.removeprefix('satark-')}.json"
    artifact_rel = f"ml/models/{artifact_name}"
    (models_dir / artifact_name).write_bytes(data)
    web_dir.mkdir(parents=True, exist_ok=True)
    (web_dir / artifact_name).write_bytes(data)
    high = _high(candidate["metrics"])
    entry = {
        "name": name, "task": task, "version": version, "status": "production", "artifact": artifact_rel,
        "sha256": sha256_bytes(data), "artifact_bytes": len(data),
        "architecture": candidate.get("architecture") or candidate.get("kind"),
        "training_dataset": (candidate["training"].get("source") or ""),
        "thresholds": candidate["thresholds"], "calibration": "uncalibrated_logit_thresholded_on_val_fpr",
        "evaluation": {"held_out": {"roc_auc": candidate["metrics"].get("test_roc_auc"),
                                    "recall_high": high.get("recall"), "fpr_high": high.get("false_positive_rate")}},
        "previous_version": current["name"] if current else None,
        "limitations": candidate.get("limitations") or "Advisory signal only; see docs/MODEL_CARDS.md.",
    }
    if current:
        ARCHIVE_DIR = models_dir / "archive"
        ARCHIVE_DIR.mkdir(exist_ok=True)
        old_file = models_dir.parent.parent / current["artifact"]
        if old_file.is_file():
            shutil.copyfile(old_file, ARCHIVE_DIR / old_file.name)
            current["archived_artifact"] = f"ml/models/archive/{old_file.name}"
            old_file.unlink()
            (web_dir / old_file.name).unlink(missing_ok=True)
        current["status"] = "superseded"
        current["artifact"] = None
    registry["models"].append(entry)
    registry["updated_at"] = time.strftime("%Y-%m-%d", time.gmtime(now))
    text = json.dumps(registry, indent=2) + "\n"
    registry_path.write_text(text, encoding="utf-8")
    (web_dir / "registry.json").write_text(text, encoding="utf-8")
    record = {"time_unix": int(time.time() if now is None else now), "action": "promote", "name": name, "task": task,
              "supersedes": result["supersedes"], "reviewer": reviewer, "note": note, "sha256": entry["sha256"],
              "warnings": report["warnings"], "allow_regression": allow_regression, "ack_high_metric": ack_high_metric}
    with open(models_dir / "promotions.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    result["applied"] = True
    return result


def rollback(task: str, reviewer: str, apply: bool = False, models_dir: Path = MODELS, web_dir: Path = WEB_MODELS,
             now: int | None = None) -> dict:
    if not reviewer.strip():
        raise GateError("a named reviewer is required")
    registry_path = models_dir / "registry.json"
    registry = load_registry(registry_path)
    current = _entry_for(registry, task)
    if not current or not current.get("previous_version"):
        raise GateError("the production model has no previous version")
    previous = next((m for m in registry["models"] if m["name"] == current["previous_version"]), None)
    archived = previous.get("archived_artifact") if previous else None
    root = models_dir.parent.parent
    if not archived or not (root / archived).is_file():
        raise GateError("the previous version's archived artifact is not available")
    data = (root / archived).read_bytes()
    if sha256_bytes(data) != previous["sha256"]:
        raise GateError("the archived artifact no longer matches its recorded SHA-256")
    result = {"applied": False, "restores": previous["name"], "retires": current["name"]}
    if not apply:
        return result
    name = Path(archived).name
    (models_dir / name).write_bytes(data)
    (web_dir / name).write_bytes(data)
    previous["status"], previous["artifact"] = "production", f"ml/models/{name}"
    previous.pop("archived_artifact", None)
    if current.get("artifact"):
        (root / current["artifact"]).unlink(missing_ok=True)
        (web_dir / Path(current["artifact"]).name).unlink(missing_ok=True)
    current["status"], current["artifact"] = "rolled_back", None
    registry["updated_at"] = time.strftime("%Y-%m-%d", time.gmtime(now))
    text = json.dumps(registry, indent=2) + "\n"
    registry_path.write_text(text, encoding="utf-8")
    (web_dir / "registry.json").write_text(text, encoding="utf-8")
    with open(models_dir / "promotions.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"time_unix": int(time.time() if now is None else now), "action": "rollback", "task": task,
                                 "restores": previous["name"], "retires": current["name"], "reviewer": reviewer}, sort_keys=True) + "\n")
    result["applied"] = True
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "promote"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--candidate", type=Path, required=True)
        cmd.add_argument("--task", required=True)
        cmd.add_argument("--allow-regression", default="")
        cmd.add_argument("--ack-high-metric", default="")
    promote_cmd = sub.choices["promote"]
    for flag in ("name", "version", "reviewer", "note"):
        promote_cmd.add_argument(f"--{flag}", required=True)
    promote_cmd.add_argument("--apply", action="store_true")
    roll = sub.add_parser("rollback")
    roll.add_argument("--task", required=True); roll.add_argument("--reviewer", required=True)
    roll.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            registry = load_registry()
            current = _entry_for(registry, args.task)
            current_model = json.loads((ROOT / current["artifact"]).read_text()) if current and current.get("artifact") else None
            report = check_candidate(json.loads(args.candidate.read_text()), current, current_model, args.allow_regression, args.ack_high_metric)
            print(json.dumps(report, indent=2))
            return 2 if report["blockers"] else 0
        if args.command == "promote":
            result = promote(args.candidate, args.task, args.name, args.version, args.reviewer, args.note, args.apply,
                             args.allow_regression, args.ack_high_metric)
        else:
            result = rollback(args.task, args.reviewer, args.apply)
        print(json.dumps(result, indent=2))
    except (GateError, OSError, ValueError, KeyError) as exc:
        print(json.dumps({"status": "blocked", "error": str(exc)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
