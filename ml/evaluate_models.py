#!/usr/bin/env python3
"""Independent held-out evaluation of SATARK's JSON linear models.

Computes accuracy, precision, recall, F1, macro-F1, ROC-AUC, PR-AUC, FPR, FNR,
Brier calibration score, confusion matrix, median inference latency, and artifact size.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
import time
from pathlib import Path
from typing import Callable, Iterable

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from train_message_model import SEED as MSG_SEED, feature_tokens as msg_tokens
from train_pdf_model import SEED as PDF_SEED, _num as pdf_num, pdf_tokens_from_features
from train_url_model import SEED as URL_SEED, doc as url_doc, feature_tokens as url_tokens, load as load_hosts, registered_domain as reg_domain


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def score_samples(
    model: dict,
    samples: Iterable[object],
    featurize: Callable[[object], Iterable[str]],
    threshold_key: str = "elevated",
) -> dict:
    weights: dict[str, float] = model["weights"]
    bias = float(model["bias"])
    threshold = float(model["thresholds"][threshold_key])

    scores = []
    probs = []
    latencies_ms = []
    for sample in samples:
        t0 = time.perf_counter()
        toks = set(featurize(sample))
        z = bias + sum(weights.get(tok, 0.0) for tok in toks)
        prob = _sigmoid(z)
        t1 = time.perf_counter()
        scores.append(z)
        probs.append(prob)
        latencies_ms.append((t1 - t0) * 1000.0)

    return {
        "scores": np.array(scores, dtype=float),
        "probs": np.array(probs, dtype=float),
        "preds": np.array([1 if s >= threshold else 0 for s in scores], dtype=int),
        "threshold": threshold,
        "median_latency_ms": float(np.median(latencies_ms)) if latencies_ms else 0.0,
    }


def compute_metrics(y_true: np.ndarray, eval_out: dict, model_path: Path, model: dict) -> dict:
    preds = eval_out["preds"]
    scores = eval_out["scores"]
    probs = eval_out["probs"]
    tp = int(((preds == 1) & (y_true == 1)).sum())
    fp = int(((preds == 1) & (y_true == 0)).sum())
    fn = int(((preds == 0) & (y_true == 1)).sum())
    tn = int(((preds == 0) & (y_true == 0)).sum())
    return {
        "model_name": model.get("name", model_path.stem),
        "artifact": str(model_path),
        "artifact_bytes": model_path.stat().st_size,
        "feature_count": len(model.get("weights", {})),
        "threshold": eval_out["threshold"],
        "test_samples": int(len(y_true)),
        "test_positives": int((y_true == 1).sum()),
        "test_negatives": int((y_true == 0).sum()),
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, preds, average="macro", zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
        "false_negative_rate": round(fn / max(fn + tp, 1), 4),
        "brier_score": round(float(brier_score_loss(y_true, probs)), 4),
        "median_latency_ms": round(eval_out["median_latency_ms"], 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }


def eval_sms(model_path: Path, data_path: Path) -> dict:
    rows, seen = [], set()
    for line in data_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        lab, _, msg = line.partition("\t")
        key = msg.strip().lower()
        if lab in ("ham", "spam") and msg and key not in seen:
            seen.add(key)
            rows.append((msg, 1 if lab == "spam" else 0))
    rng = random.Random(MSG_SEED)
    rng.shuffle(rows)
    test = rows[int(0.9 * len(rows)):]
    y_true = np.array([l for _, l in test], dtype=int)
    model = json.loads(model_path.read_text(encoding="utf-8"))
    out = score_samples(model, [m for m, _ in test], msg_tokens, threshold_key="high")
    return compute_metrics(y_true, out, model_path, model)


def eval_pdf(model_path: Path, data_path: Path) -> dict:
    rows, seen = [], set()
    with data_path.open(encoding="utf-8", errors="ignore", newline="") as f:
        for r in csv.DictReader(f):
            cls = (r.get("Class") or "").strip().lower()
            if cls not in ("malicious", "benign"):
                continue
            fname = (r.get("Fine name") or r.get("file_name") or "").strip()
            if fname and fname in seen:
                continue
            if fname:
                seen.add(fname)
            toks = pdf_tokens_from_features(
                pdf_num(r.get("pdfsize")), pdf_num(r.get("pages")), pdf_num(r.get("isEncrypted")),
                pdf_num(r.get("obj")), pdf_num(r.get("endobj")), pdf_num(r.get("stream")),
                pdf_num(r.get("endstream")), pdf_num(r.get("xref")), pdf_num(r.get("trailer")),
                pdf_num(r.get("startxref")), pdf_num(r.get("ObjStm")), pdf_num(r.get("JS")),
                pdf_num(r.get("Javascript")), pdf_num(r.get("AA")), pdf_num(r.get("OpenAction")),
                pdf_num(r.get("Acroform")), pdf_num(r.get("JBIG2Decode")), pdf_num(r.get("RichMedia")),
                pdf_num(r.get("launch")), pdf_num(r.get("EmbeddedFile")), pdf_num(r.get("XFA")),
            )
            rows.append((toks, 1 if cls == "malicious" else 0))
    rng = random.Random(PDF_SEED)
    rng.shuffle(rows)
    test = rows[int(0.9 * len(rows)):]
    y_true = np.array([l for _, l in test], dtype=int)
    model = json.loads(model_path.read_text(encoding="utf-8"))
    out = score_samples(model, [t for t, _ in test], lambda t: t, threshold_key="high")
    return compute_metrics(y_true, out, model_path, model)


def eval_url(model_path: Path, phish_path: Path, benign_path: Path) -> dict:
    phish = load_hosts(phish_path)
    benign = load_hosts(benign_path)
    # Use the exact registered-domain-disjoint split from train_url_model.py
    by_dom: dict[str, list[tuple[str, int]]] = {}
    for h in phish:
        by_dom.setdefault(reg_domain(h), []).append((h, 1))
    for h in benign:
        by_dom.setdefault(reg_domain(h), []).append((h, 0))
    doms = list(by_dom.keys())
    rng = random.Random(URL_SEED)
    rng.shuffle(doms)
    test_doms = doms[int(0.9 * len(doms)):]
    test = [item for d in test_doms for item in by_dom[d]]
    y_true = np.array([l for _, l in test], dtype=int)
    model = json.loads(model_path.read_text(encoding="utf-8"))
    out = score_samples(model, [h for h, _ in test], lambda h: url_tokens(url_doc(h)), threshold_key="high")
    return compute_metrics(y_true, out, model_path, model)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    results = []
    sms_data = Path("ml/datasets/raw/uci_sms_spam_collection.tsv")
    pdf_data = Path("ml/datasets/raw/PDFMalware2022.csv")
    uci_phish = Path("ml/.datasets/uci/phiusiil_phishing_hosts.txt")
    uci_benign = Path("ml/.datasets/uci/phiusiil_benign_hosts.txt")

    for mp in (Path("ml/models/message-v1.json"), Path("ml/.datasets/candidates/message-v2-candidate.json")):
        if mp.is_file() and sms_data.is_file():
            results.append({"task": "sms", **eval_sms(mp, sms_data)})

    for mp in (Path("ml/models/pdf-v1.json"), Path("ml/.datasets/candidates/pdf-v2-candidate.json")):
        if mp.is_file() and pdf_data.is_file():
            results.append({"task": "pdf", **eval_pdf(mp, pdf_data)})

    if uci_phish.is_file() and uci_benign.is_file():
        for mp in (Path("ml/models/url-host-v1.json"), Path("ml/.datasets/candidates/url-host-v2-candidate.json")):
            if mp.is_file():
                results.append({"task": "url_uci_phiusiil", **eval_url(mp, uci_phish, uci_benign)})

    payload = json.dumps({"evaluations": results}, indent=2)
    if args.out:
        args.out.write_text(payload + "\n", encoding="utf-8")
    print(payload)


if __name__ == "__main__":
    main()
