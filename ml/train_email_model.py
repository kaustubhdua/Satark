#!/usr/bin/env python3
"""Train SATARK's email text model from labelled email CSV corpora.

Accepted schemas:
- body,label (Zenodo 2025 merged corpus; label 0 safe, 1 spam/scam/phishing)
- sender,subject,body,label (legacy corpora)
- Email Text,Email Type (Safe Email / Phishing Email)

Sender/source groups are kept in one split when present. Body-only datasets have
no sender or source identifiers, so exact deduplication is followed by a seeded
random split and this limitation is recorded in the model metadata.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.train_message_model import feature_tokens  # noqa: E402
from ml.training_validation import validate_binary_splits  # noqa: E402

SEED = 20261206
MAX_FEATURES = 16000
MAX_CHARS = 3000


def sender_domain(sender: str) -> str:
    match = re.search(r"@([A-Za-z0-9.\-]+)", sender or "")
    return match.group(1).lower() if match else (sender or "unknown").lower()


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def main() -> None:
    import numpy as np
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import StratifiedGroupKFold

    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", default="ml/candidates/email-candidate.json")
    ap.add_argument("--source", default="user-provided email CSV; see provenance manifest")
    a = ap.parse_args()
    csv.field_size_limit(2**31 - 1)

    rows: list[tuple[str, int, str | None]] = []
    seen: set[str] = set()
    schema = "unknown"
    with open(a.data, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        original_fields = reader.fieldnames or []
        fields = {str(name).strip().lower(): name for name in original_fields}
        if "email text" in fields and "email type" in fields:
            schema = "Email Text/Email Type"
        elif "body" in fields and "label" in fields:
            schema = "body/label"
        elif "label" in fields and ("subject" in fields or "body" in fields):
            schema = "subject/body/label"
        else:
            raise SystemExit(f"Unsupported email CSV schema: {original_fields}")

        for row in reader:
            if schema == "Email Text/Email Type":
                kind = str(row.get(fields["email type"], "")).strip().lower()
                if kind not in ("safe email", "phishing email"):
                    continue
                label = 1 if kind == "phishing email" else 0
                text = str(row.get(fields["email text"], "") or "")
            else:
                raw_label = str(row.get(fields["label"], "")).strip()
                if raw_label not in ("0", "1"):
                    continue
                label = int(raw_label)
                subject = str(row.get(fields.get("subject", ""), "") or "")
                body = str(row.get(fields.get("body", ""), "") or "")
                text = subject + "\n" + body

            text = re.sub(r"\s+", " ", text).strip()[:MAX_CHARS]
            if len(text) < 30:
                continue
            key = hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()
            if key in seen:
                continue
            seen.add(key)

            sender_key = fields.get("sender")
            source_key = fields.get("source")
            group = None
            if sender_key:
                sender = str(row.get(sender_key, "") or "").strip()
                if sender:
                    group = "sender:" + sender_domain(sender)
            if group is None and source_key:
                source = str(row.get(source_key, "") or "").strip()
                if source:
                    group = "source:" + source
            rows.append((text, label, group))

    if len(rows) < 30 or len({label for _, label, _ in rows}) != 2:
        raise SystemExit(f"Insufficient labelled email rows after cleaning: {len(rows)}")
    grouped = all(group is not None for _, _, group in rows)
    rng = random.Random(SEED)
    if grouped:
        group_labels = {}
        for _, label, group in rows:
            group_labels.setdefault(group, set()).add(label)
        for label in (0, 1):
            count = sum(1 for labels in group_labels.values() if label in labels)
            if count < 5:
                raise SystemExit(
                    f"Need at least five distinct sender/source groups containing class {label}; got {count}"
                )

    if grouped:
        labels = np.asarray([label for _, label, _ in rows], dtype=int)
        group_ids = np.asarray([group for _, _, group in rows])
        splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
        folds = list(splitter.split(np.zeros(len(labels)), labels, group_ids))
        test_indices = folds[0][1]
        val_indices = folds[1][1]
        test_groups = set(group_ids[test_indices])
        val_groups = set(group_ids[val_indices])
        if test_groups & val_groups:
            raise SystemExit("Sender/source leakage between validation and test groups")
        train_indices = np.asarray([
            i for i, group in enumerate(group_ids)
            if group not in test_groups and group not in val_groups
        ])
        partitions = {
            0: [rows[i] for i in train_indices],
            1: [rows[i] for i in val_indices],
            2: [rows[i] for i in test_indices],
        }
        split_description = "StratifiedGroupKFold 5-fold; disjoint sender-domain/source groups"
    else:
        rng.shuffle(rows)
        n = len(rows)
        tr, va = int(.8 * n), int(.9 * n)
        partitions = {0: rows[:tr], 1: rows[tr:va], 2: rows[va:]}
        split_description = "seeded random 80/10/10; source/sender IDs unavailable"

    parts = {name: partitions[i] for name, i in (("train", 0), ("val", 1), ("test", 2))}
    y = {name: np.asarray([label for _, label, _ in values], dtype=int)
         for name, values in parts.items()}
    validate_binary_splits(y)

    cv = CountVectorizer(analyzer=feature_tokens, binary=True, max_features=MAX_FEATURES, min_df=2)
    cv.fit([text for text, _, _ in parts["train"]])
    X = {name: cv.transform([text for text, _, _ in values]) for name, values in parts.items()}
    clf = LogisticRegression(C=1.0, max_iter=1000, solver="liblinear", class_weight="balanced")
    clf.fit(X["train"], y["train"])

    val_scores = clf.decision_function(X["val"])
    benign = np.sort(val_scores[y["val"] == 0])
    high = float(benign[min(int(.99 * len(benign)), len(benign) - 1)])
    elevated = float(benign[min(int(.95 * len(benign)), len(benign) - 1)])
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

    inverse = {index: token for token, index in cv.vocabulary_.items()}
    weights = {inverse[int(i)]: round(float(clf.coef_[0][i]), 6)
               for i in np.nonzero(clf.coef_[0])[0]}
    file_hash = hashlib.sha256()
    with open(a.data, "rb") as data_file:
        for chunk in iter(lambda: data_file.read(1024 * 1024), b""):
            file_hash.update(chunk)

    model = {
        "name": "satark-email-v1",
        "kind": "binary-token-logistic-regression",
        "bias": round(float(clf.intercept_[0]), 6),
        "thresholds": {"elevated": round(elevated, 6), "high": round(high, 6)},
        "weights": weights,
        "max_chars": MAX_CHARS,
        "training": {
            "source": a.source,
            "schema": schema,
            "examples": len(rows),
            "seed": SEED,
            "split": split_description,
            "file_sha256": file_hash.hexdigest(),
        },
        "metrics": {
            "test_roc_auc": float(roc_auc_score(test_y, test_scores)),
            "test_examples": int(len(test_y)),
            "test_phishing": int(test_y.sum()),
            "at_high_threshold": rate(high),
            "at_elevated_threshold": rate(elevated),
        },
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    print(json.dumps(model["metrics"], indent=2))


if __name__ == "__main__":
    main()
