#!/usr/bin/env python3
"""Verify and describe the training datasets that are committed to Git.

For each committed raw file the manifest records the SHA-256, size, row count,
class distribution, exact-duplicate and label-conflict counts, and a
deterministic train/validation/test assignment. The split is keyed on a hash of
the sample *content*, so identical samples always land in the same split and a
duplicate cannot leak from train into test.

    python -m ml.datasets.manifest --check     # fail if files, hashes or stats drifted
    python -m ml.datasets.manifest --write     # regenerate ml/datasets/manifest.json

The manifest describes data; it does not make a dataset's licence or label
quality better than its upstream source. Fields that are not known are null.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
MANIFEST = HERE / "manifest.json"
SPLITS = (("train", 70), ("validation", 15), ("test", 15))
SPLIT_SALT = "satark-dataset-split-v1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def split_for(content_key: str) -> str:
    """Deterministic split from sample content; identical content, identical split."""
    bucket = int(hashlib.sha256(f"{SPLIT_SALT}\0{content_key}".encode("utf-8")).hexdigest(), 16) % 100
    edge = 0
    for name, share in SPLITS:
        edge += share
        if bucket < edge:
            return name
    return SPLITS[-1][0]


def _sms_samples(path: Path) -> list[tuple[str, str]]:
    samples: list[tuple[str, str]] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line:
                continue
            label, _, text = line.partition("\t")
            samples.append((label, text.strip().lower()))
    return samples


def _pdf_samples(path: Path) -> list[tuple[str, str]]:
    samples: list[tuple[str, str]] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            label = row.get("Class", "")
            features = "|".join(v for k, v in row.items() if k not in ("File name", "Class"))
            samples.append((label, features))
    return samples


def _arff_samples(path: Path) -> list[tuple[str, str]]:
    """Read the UCI phishing feature table without evaluating any web content."""
    samples: list[tuple[str, str]] = []
    in_data = False
    with path.open("r", encoding="utf-8", errors="strict", newline="") as handle:
        for line_number, line in enumerate(handle, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("%"):
                continue
            if not in_data:
                if stripped.lower() == "@data":
                    in_data = True
                continue
            row = next(csv.reader([stripped]))
            values = [value.strip() for value in row]
            if len(values) != 31:
                raise ValueError(f"{path}:{line_number}: expected 31 ARFF columns, got {len(values)}")
            if values[-1] not in {"-1", "1"}:
                raise ValueError(f"{path}:{line_number}: unknown phishing label {values[-1]!r}")
            if any(value not in {"-1", "0", "1"} for value in values[:-1]):
                raise ValueError(f"{path}:{line_number}: invalid feature value")
            samples.append((values[-1], "|".join(values[:-1])))
    if not in_data:
        raise ValueError(f"{path}: missing @data section")
    return samples


SOURCES = {
    "uci-sms-spam-collection": {
        "path": "raw/uci_sms_spam_collection.tsv",
        "reader": _sms_samples,
        "task": "sms-spam",
        "positive_label": "spam",
        "negative_label": "ham",
        "source_url": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        "doi": "https://doi.org/10.24432/C5CC84",
        "licence": "CC BY 4.0",
        "label_provenance": "Upstream annotation by the dataset authors (Almeida & Hidalgo, 2011); not re-labelled here.",
        "transformations": "Phone-like strings, e-mail addresses and URLs replaced with fixed placeholders (see raw/README.md).",
        "duplicate_key": "lower-cased message text",
    },
    "cic-evasive-pdfmal2022": {
        "path": "raw/PDFMalware2022.csv",
        "reader": _pdf_samples,
        "task": "pdf-malware-features",
        "positive_label": "Malicious",
        "negative_label": "Benign",
        "source_url": "https://www.unb.ca/cic/datasets/pdfmal-2022.html",
        "doi": None,
        "licence": "CIC terms permit redistribution and mirroring with citation of the dataset and paper (see raw/README.md)",
        "label_provenance": "Upstream labels from the CIC authors (Issakhani et al., ICISSP 2022); not re-labelled here.",
        "transformations": "Feature table only; one row with Class=NaN removed. No PDF binaries are committed.",
        "duplicate_key": "all feature columns except 'File name' and 'Class'",
    },

    "uci-phishing-websites-327": {
        "path": "raw/uci_phishing_websites_327.arff",
        "reader": _arff_samples,
        "task": "url-page-feature-benchmark",
        "positive_label": "-1 (phishing)",
        "negative_label": "1 (legitimate)",
        "source_url": "https://archive.ics.uci.edu/dataset/327/phishing+websites",
        "doi": "https://doi.org/10.24432/C51W2X",
        "licence": "CC BY 4.0",
        "label_provenance": "Upstream labels supplied by Rami Mohammad and Lee McCluskey; label -1 = phishing, 1 = legitimate. No relabelling performed.",
        "transformations": "Original ARFF feature rows retained; no URL strings, web pages or binaries are included.",
        "duplicate_key": "30 feature values excluding the Result label",
        "split_key_description": "30-feature duplicate key",
    },

}


def validate_samples(source_id: str, spec: dict, samples: list[tuple[str, str]]) -> None:
    """Reject empty datasets, missing labels/features and labels outside the source contract."""
    if not samples:
        raise ValueError(f"{source_id}: dataset is empty")

    allowed_labels = {
        str(spec["positive_label"]).split(" (", 1)[0].strip(),
        str(spec["negative_label"]).split(" (", 1)[0].strip(),
    }
    for row_number, sample in enumerate(samples, 1):
        if not isinstance(sample, tuple) or len(sample) != 2:
            raise ValueError(f"{source_id}: row {row_number} is not a (label, content) pair")
        label, content = sample
        normalized_label = str(label or "").strip()
        if not normalized_label:
            raise ValueError(f"{source_id}: row {row_number} has a missing label")
        if normalized_label not in allowed_labels:
            raise ValueError(
                f"{source_id}: row {row_number} has unknown label {normalized_label!r}; "
                f"expected one of {sorted(allowed_labels)}"
            )
        if content is None or not str(content).strip():
            raise ValueError(f"{source_id}: row {row_number} has empty sample content")


def describe(source_id: str, spec: dict) -> dict:
    path = HERE / spec["path"]
    samples = spec["reader"](path)
    validate_samples(source_id, spec, samples)
    labels = Counter(label for label, _ in samples)
    by_content: dict[str, set[str]] = {}
    for label, content in samples:
        by_content.setdefault(content, set()).add(label)
    split_counts: dict[str, Counter] = {name: Counter() for name, _ in SPLITS}
    for label, content in samples:
        split_counts[split_for(content)][label] += 1
    duplicate_rows = len(samples) - len(by_content)
    return {
        "id": source_id,
        "task": spec["task"],
        "file": spec["path"],
        "sha256": sha256_file(path),
        "size_bytes": path.stat().st_size,
        "rows": len(samples),
        "class_distribution": dict(sorted(labels.items())),
        "positive_label": spec["positive_label"],
        "negative_label": spec["negative_label"],
        "duplicate_key": spec["duplicate_key"],
        "duplicate_rows": duplicate_rows,
        "label_conflicts": sum(1 for found in by_content.values() if len(found) > 1),
        "split": {
            "method": f"sha256('{SPLIT_SALT}' + NUL + {spec.get('split_key_description', 'duplicate key')}) mod 100; "
                      + ", ".join(f"{name} < {sum(s for _, s in SPLITS[: i + 1])}" for i, (name, _) in enumerate(SPLITS)),
            "counts": {name: dict(sorted(counts.items())) for name, counts in split_counts.items()},
        },
        "source_url": spec["source_url"],
        "doi": spec["doi"],
        "licence": spec["licence"],
        "label_provenance": spec["label_provenance"],
        "transformations": spec["transformations"],
        "acquisition_date": None,
        "acquisition_date_note": "Not recorded when the file was first committed; do not infer it from Git history.",
    }


def build() -> dict:
    return {
        "schema_version": 1,
        "note": "Describes only datasets committed under ml/datasets/raw. Larger corpora are acquired by the scripts in ml/datasets and are not listed here.",
        "datasets": [describe(source_id, spec) for source_id, spec in SOURCES.items()],
    }


def check(manifest: dict, expected: dict) -> list[str]:
    problems: list[str] = []
    have = {d["id"]: d for d in manifest.get("datasets", [])}
    for entry in expected["datasets"]:
        recorded = have.get(entry["id"])
        if recorded is None:
            problems.append(f"{entry['id']}: missing from manifest.json")
        elif recorded != entry:
            changed = sorted(k for k in entry if recorded.get(k) != entry[k])
            problems.append(f"{entry['id']}: manifest out of date for {', '.join(changed)}")
    for extra in sorted(set(have) - {d["id"] for d in expected["datasets"]}):
        problems.append(f"{extra}: listed in manifest.json but no longer a known source")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="verify manifest.json against the committed files")
    mode.add_argument("--write", action="store_true", help="regenerate manifest.json")
    args = parser.parse_args(argv)
    expected = build()
    if args.write:
        MANIFEST.write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        try:
            shown = MANIFEST.relative_to(HERE.parent.parent)
        except ValueError:
            shown = MANIFEST
        print(f"wrote {shown}")
        return 0
    if not MANIFEST.exists():
        print("manifest.json is missing; run --write", file=sys.stderr)
        return 1
    problems = check(json.loads(MANIFEST.read_text(encoding="utf-8")), expected)
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("dataset manifest matches the committed files")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
