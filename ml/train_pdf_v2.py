#!/usr/bin/env python3
"""Train SATARK's v2 PDF structural risk model (Gradient Boosted Decision Trees, exported as pure JSON).

Audits CIC-Evasive-PDFMal2022 for exact duplicates and conflicting labels on the 21
browser-extractable structural features, benchmarks linear vs tree ensembles on the
deduplicated stratified split, and exports a compact dependency-free JSON GBDT artifact.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any



def _num(val) -> float:
    """Parse a CIC-Evasive-PDFMal2022 cell; blanks and unparsable values become -1."""
    try:
        text = str(val).strip()
        if not text or text.lower() in ("nan", "none", "-1"):
            return -1.0
        if "(" in text:  # values such as "1(1)"
            text = text.split("(", 1)[0].strip()
        return float(text)
    except Exception:
        return -1.0

SEED = 20261206

# Order must match extractPdfStats() in web/src/lib/learned-models.mjs
CSV_COLUMNS = [
    "pdfsize", "pages", "isEncrypted", "obj", "endobj",
    "stream", "endstream", "xref", "trailer", "startxref",
    "objstm", "js", "javascript", "AA", "OpenAction",
    "Acroform", "JBIG2Decode", "RichMedia", "launch", "EmbeddedFile",
    "XFA",
]
JS_FEATURE_KEYS = [
    "pdfsizeKb", "pages", "isEncrypted", "obj", "endobj",
    "stream", "endstream", "xref", "trailer", "startxref",
    "objstm", "js", "javascript", "aa", "openaction",
    "acroform", "jbig2", "richmedia", "launch", "embeddedfile",
    "xfa",
]


def score_gbdt_json(model: dict, feature_vector: list[float]) -> float:
    """Reference Python scorer matching web/src/lib/learned-models.mjs bit-for-bit."""
    score = float(model["init_logit"])
    lr = float(model["learning_rate"])
    for tree in model["trees"]:
        idx = 0
        while True:
            feat_idx, threshold, left, right, leaf_val = tree[idx]
            if feat_idx < 0:
                score += lr * leaf_val
                break
            idx = left if feature_vector[feat_idx] <= threshold else right
    return score


def _eval_at_threshold(y_true: Any, scores: Any, th: float) -> dict:
    from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
    preds = (scores >= th).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds).ravel()
    return {
        "threshold": round(float(th), 6),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / max(1, fp + tn)), 4),
        "confusion_matrix": {"tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn)},
    }


def _export_tree(estimator) -> list[list]:
    tree = estimator.tree_
    nodes: list[list] = []
    for i in range(tree.node_count):
        left = int(tree.children_left[i])
        right = int(tree.children_right[i])
        if left == -1 and right == -1:
            nodes.append([-1, 0.0, -1, -1, round(float(tree.value[i][0][0]), 6)])
        else:
            nodes.append([
                int(tree.feature[i]),
                round(float(tree.threshold[i]), 6),
                left,
                right,
                0.0,
            ])
    return nodes


def main() -> None:
    import numpy as np
    from sklearn.ensemble import (
        GradientBoostingClassifier,
        HistGradientBoostingClassifier,
        RandomForestClassifier,
    )
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        average_precision_score,
        brier_score_loss,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from sklearn.model_selection import StratifiedShuffleSplit
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="ml/datasets/raw/PDFMalware2022.csv")
    ap.add_argument("--out", default="ml/candidates/pdf-candidate.json")
    args = ap.parse_args()

    csv_path = Path(args.csv)
    raw_bytes = csv_path.read_bytes()
    csv_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    rows: list[tuple[tuple[float, ...], int]] = []
    with csv_path.open(encoding="utf-8", errors="replace", newline="") as f:
        for r in csv.DictReader(f):
            cls = (r.get("Class") or "").strip().lower()
            if cls not in ("malicious", "benign"):
                continue
            y = 1 if cls == "malicious" else 0
            x = tuple(_num(r.get(c, -1)) for c in CSV_COLUMNS)
            rows.append((x, y))

    by_x: dict[tuple[float, ...], list[int]] = defaultdict(list)
    for x, y in rows:
        by_x[x].append(y)

    conflicts = sum(1 for ys in by_x.values() if len(set(ys)) > 1)
    dedup = [(list(x), ys[0]) for x, ys in by_x.items() if len(set(ys)) == 1]

    X = np.array([d[0] for d in dedup], dtype=np.float64)
    y = np.array([d[1] for d in dedup], dtype=np.int64)

    sss1 = StratifiedShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED)
    tr_val, te_idx = next(sss1.split(X, y))
    sss2 = StratifiedShuffleSplit(n_splits=1, test_size=0.15 / 0.85, random_state=SEED)
    tr, va = next(sss2.split(X[tr_val], y[tr_val]))
    tr_idx, va_idx = tr_val[tr], tr_val[va]

    # Benchmark architectures on identical leakage-audited split
    benchmark = {}
    candidates = {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0, random_state=SEED)),
        "random_forest": RandomForestClassifier(n_estimators=120, max_depth=12, random_state=SEED, n_jobs=1),
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=150, max_depth=6, learning_rate=0.08, random_state=SEED),
        "gradient_boosting": GradientBoostingClassifier(n_estimators=80, max_depth=4, learning_rate=0.08, random_state=SEED),
    }
    gbdt_clf = None
    for arch_name, clf in candidates.items():
        clf.fit(X[tr_idx], y[tr_idx])
        probs = clf.predict_proba(X[te_idx])[:, 1]
        preds = (probs >= 0.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(y[te_idx], preds).ravel()
        benchmark[arch_name] = {
            "roc_auc": round(float(roc_auc_score(y[te_idx], probs)), 4),
            "pr_auc": round(float(average_precision_score(y[te_idx], probs)), 4),
            "f1": round(float(f1_score(y[te_idx], preds)), 4),
            "precision": round(float(precision_score(y[te_idx], preds)), 4),
            "recall": round(float(recall_score(y[te_idx], preds)), 4),
            "fpr": round(float(fp / max(1, fp + tn)), 4),
        }
        if arch_name == "gradient_boosting":
            gbdt_clf = clf

    assert gbdt_clf is not None
    # Export compact GBDT JSON
    prior_prob = float(gbdt_clf.init_.class_prior_[1])
    init_logit = round(float(np.log(prior_prob / (1.0 - prior_prob))), 6)
    trees = [_export_tree(est[0]) for est in gbdt_clf.estimators_]

    draft_model = {
        "init_logit": init_logit,
        "learning_rate": 0.08,
        "trees": trees,
    }

    val_scores = np.array([score_gbdt_json(draft_model, row.tolist()) for row in X[va_idx]], dtype=np.float64)
    neg_val = sorted(val_scores[y[va_idx] == 0])
    elevated_th = round(float(neg_val[int(len(neg_val) * 0.97)]), 6)
    high_th = round(float(neg_val[int(len(neg_val) * 0.992)]), 6)

    te_scores = np.array([score_gbdt_json(draft_model, row.tolist()) for row in X[te_idx]], dtype=np.float64)
    te_probs = 1.0 / (1.0 + np.exp(-np.clip(te_scores, -40.0, 40.0)))

    artifact = {
        "name": "satark-pdf-v2",
        "kind": "binary-gbdt",
        "version": "2.0.0",
        "feature_names": JS_FEATURE_KEYS,
        "init_logit": init_logit,
        "learning_rate": 0.08,
        "trees": trees,
        "thresholds": {
            "elevated": elevated_th,
            "high": high_th,
        },
        "training": {
            "source": "CIC-Evasive-PDFMal2022 (University of New Brunswick Canadian Institute for Cybersecurity)",
            "dataset_sha256": csv_sha256,
            "raw_rows": len(rows),
            "duplicate_feature_rows_removed": len(rows) - len(by_x),
            "conflicting_label_vectors_removed": conflicts,
            "deduplicated_rows": len(dedup),
            "split": f"deduplicated_stratified_70_15_15 (train={len(tr_idx)}, val={len(va_idx)}, test={len(te_idx)})",
            "seed": SEED,
        },
        "metrics": {
            "test_roc_auc": round(float(roc_auc_score(y[te_idx], te_probs)), 4),
            "test_pr_auc": round(float(average_precision_score(y[te_idx], te_probs)), 4),
            "test_brier": round(float(brier_score_loss(y[te_idx], te_probs)), 4),
            "at_elevated_threshold": _eval_at_threshold(y[te_idx], te_scores, elevated_th),
            "at_high_threshold": _eval_at_threshold(y[te_idx], te_scores, high_th),
            "benchmark_on_deduplicated_split": benchmark,
        },
        "limitations": (
            "Scores 21 static PDF structural object/action features extracted without executing JavaScript or "
            "decompressing embedded payloads. Does not replace sandboxed PDF detonation."
        ),
    }

    encoded_bytes = (json.dumps(artifact, separators=(",", ":")) + "\n").encode("utf-8")
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(encoded_bytes)  # candidate only; ml/promote.py is the only path to production

    print(f"Exported {out_path} ({len(encoded_bytes)} bytes, {len(trees)} trees)")
    print("Benchmark:", json.dumps(benchmark, indent=2))
    print("Test ROC-AUC:", artifact["metrics"]["test_roc_auc"], "PR-AUC:", artifact["metrics"]["test_pr_auc"])
    print("At high threshold:", json.dumps(artifact["metrics"]["at_high_threshold"]))


if __name__ == "__main__":
    main()
