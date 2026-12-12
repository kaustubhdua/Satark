#!/usr/bin/env python3
"""Train SATARK's image forensics / synthetic-image advisory model.

Training cache is prepared by ml/datasets/prepare_image_corpus.py from the
CC BY 4.0 Zitacron/real-vs-ai-corpus stream. The cache contains compact pixel /
ELA features, labels, source dataset, source licence and image hashes.
Train/validation/test are split by upstream source group, not random image row.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

from ml.training_validation import validate_binary_splits

SEED = 20261206


def _bucket(val: float, edges: list[float]) -> int:
    for i, edge in enumerate(edges):
        if val <= edge:
            return i
    return len(edges)


def extract_image_tokens(
    width: int, height: int, ela_mean: float, ela_std: float,
    ela_high_ratio: float, lap_mean: float, lap_std: float,
    flat_ratio: float, sat_mean: float,
) -> set[str]:
    tokens = {
        f"@ela_m{_bucket(ela_mean, [2.0, 4.5, 8.0, 14.0])}",
        f"@ela_s{_bucket(ela_std, [2.5, 5.0, 9.0, 15.0])}",
        f"@ela_h{_bucket(ela_high_ratio, [0.01, 0.05, 0.15, 0.35])}",
        f"@lap_m{_bucket(lap_mean, [6.0, 14.0, 26.0, 45.0])}",
        f"@lap_s{_bucket(lap_std, [8.0, 18.0, 32.0, 55.0])}",
        f"@flat{_bucket(flat_ratio, [0.05, 0.18, 0.40, 0.70])}",
        f"@sat{_bucket(sat_mean, [0.15, 0.30, 0.50, 0.72])}",
    }
    if width == height:
        tokens.add("@square")
    if width in (512, 768, 1024, 1536, 2048) or height in (512, 768, 1024, 1536, 2048):
        tokens.add("@pow2_dim")
    if max(width, height) >= 1600:
        tokens.add("@high_res")
    elif max(width, height) <= 600:
        tokens.add("@low_res")
    return tokens


def main() -> None:
    import numpy as np
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import StratifiedGroupKFold

    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default="ml/.datasets/image_forensics_zitacron.csv")
    ap.add_argument("--out", default="ml/candidates/image-candidate.json")
    a = ap.parse_args()

    rows = []
    seen = set()
    with open(a.cache, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            label = int(r["label"])
            source = r["source_dataset"].strip()
            license_id = r["source_license"].strip().lower()
            if label not in (0, 1) or not source or license_id not in {"cc-by-4.0", "apache-2.0", "mit"}:
                continue
            image_hash = r.get("image_sha256", "")
            if image_hash and image_hash in seen:
                continue
            if image_hash:
                seen.add(image_hash)
            tokens = sorted(extract_image_tokens(
                int(float(r["width"])), int(float(r["height"])),
                float(r["ela_mean"]), float(r["ela_std"]), float(r["ela_high_ratio"]),
                float(r["lap_mean"]), float(r["lap_std"]), float(r["flat_ratio"]),
                float(r["sat_mean"]),
            ))
            rows.append((" ".join(tokens), label, source, license_id))

    if len(rows) < 200 or len({label for _, label, _, _ in rows}) != 2:
        raise SystemExit(f"Insufficient licensed image rows: {len(rows)}")
    X_docs = [text for text, _, _, _ in rows]
    y_all = np.asarray([label for _, label, _, _ in rows], dtype=int)
    groups = np.asarray([source for _, _, source, _ in rows])
    unique_by_class = {
        label: len({source for _, y, source, _ in rows if y == label})
        for label in (0, 1)
    }
    if min(unique_by_class.values()) < 5:
        raise SystemExit(
            f"Need at least five distinct source datasets per class for five-fold source-held-out splits; got {unique_by_class}"
        )

    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    folds = list(splitter.split(np.zeros(len(y_all)), y_all, groups))
    test_idx = folds[0][1]
    val_idx = folds[1][1]
    test_groups, val_groups = set(groups[test_idx]), set(groups[val_idx])
    if test_groups & val_groups:
        raise SystemExit("Source leakage: validation and test groups overlap")
    train_idx = np.asarray([
        i for i, group in enumerate(groups)
        if group not in test_groups and group not in val_groups
    ])
    partitions = {"train": train_idx, "val": val_idx, "test": test_idx}
    y = {name: y_all[idx] for name, idx in partitions.items()}
    validate_binary_splits(y)

    vectorizer = CountVectorizer(analyzer=lambda text: text.split(), binary=True, min_df=2)
    vectorizer.fit([X_docs[i] for i in train_idx])
    X = {name: vectorizer.transform([X_docs[i] for i in idx]) for name, idx in partitions.items()}
    clf = LogisticRegression(C=1.0, max_iter=1000, solver="liblinear", class_weight="balanced")
    clf.fit(X["train"], y["train"])

    val_scores = clf.decision_function(X["val"])
    real_scores = np.sort(val_scores[y["val"] == 0])
    high = float(real_scores[min(int(.99 * len(real_scores)), len(real_scores) - 1)])
    elevated = float(real_scores[min(int(.95 * len(real_scores)), len(real_scores) - 1)])
    test_scores, test_y = clf.decision_function(X["test"]), y["test"]

    def rate(threshold: float) -> dict:
        pred = test_scores >= threshold
        tp = int((pred & (test_y == 1)).sum())
        fp = int((pred & (test_y == 0)).sum())
        fn = int((~pred & (test_y == 1)).sum())
        tn = int((~pred & (test_y == 0)).sum())
        return {"threshold": threshold, "recall": tp / max(tp + fn, 1),
                "false_positive_rate": fp / max(fp + tn, 1),
                "precision": tp / max(tp + fp, 1), "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    inverse = {index: token for token, index in vectorizer.vocabulary_.items()}
    weights = {inverse[int(i)]: round(float(clf.coef_[0][i]), 6)
               for i in np.nonzero(clf.coef_[0])[0]}
    source_counts = {}
    source_licenses = {}
    for source in sorted(set(groups)):
        source_counts[source] = {
            "real": int(sum(1 for _, label, group, _ in rows if group == source and label == 0)),
            "ai": int(sum(1 for _, label, group, _ in rows if group == source and label == 1)),
        }
        source_licenses[source] = sorted({license_id for _, _, group, license_id in rows if group == source})
    model = {
        "name": "satark-image-v2",
        "kind": "binary-token-logistic-regression",
        "bias": round(float(clf.intercept_[0]), 6),
        "thresholds": {"elevated": round(elevated, 6), "high": round(high, 6)},
        "weights": weights,
        "training": {
            "source": "Zitacron/real-vs-ai-corpus (CC BY 4.0; per-row source licences filtered to CC BY 4.0, Apache-2.0 and MIT)",
            "examples": len(rows),
            "seed": SEED,
            "split": "StratifiedGroupKFold 5-fold; disjoint upstream source groups for train/validation/test",
            "source_groups": source_counts,
            "source_licenses": source_licenses,
            "cache_sha256": hashlib.sha256(Path(a.cache).read_bytes()).hexdigest(),
        },
        "metrics": {
            "test_roc_auc": float(roc_auc_score(test_y, test_scores)),
            "test_examples": int(len(test_y)),
            "test_ai_or_synthetic": int(test_y.sum()),
            "at_high_threshold": rate(high),
            "at_elevated_threshold": rate(elevated),
        },
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    print(json.dumps(model["metrics"], indent=2))


if __name__ == "__main__":
    main()
