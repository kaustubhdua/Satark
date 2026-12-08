#!/usr/bin/env python3
"""Fetch a bounded, license-filtered, multi-source sample from Zitacron/real-vs-ai-corpus
via the HuggingFace datasets-server HTTP API (no extra hub packages required).

Computes compact ELA/Laplacian/flatness/saturation features in memory, deduplicates by
image SHA-256, and writes ml/.datasets/image_forensics_zitacron.csv for source-disjoint training.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import warnings
from PIL import Image

from ml.datasets.image_safety import MAX_IMAGE_PIXELS, safe_image_dimensions
from ml.datasets.prepare_image_corpus import ALLOWED_LICENSES, DATASET_ID, compute_features_from_pil

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
warnings.simplefilter("error", Image.DecompressionBombWarning)


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "SATARK-dataset-preparer/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def process_row(row: dict) -> dict | None:
    try:
        label = int(row.get("label", -1))
        source = str(row.get("source_dataset") or "").strip()
        lic = str(row.get("source_license") or "").strip().lower()
        img_meta = row.get("image") or {}
        src_url = img_meta.get("src")
        if label not in (0, 1) or not source or lic not in ALLOWED_LICENSES or not src_url:
            return None
        req = urllib.request.Request(src_url, headers={"User-Agent": "SATARK-dataset-preparer/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read(12 * 1024 * 1024)
        img_sha = hashlib.sha256(raw).hexdigest()
        with Image.open(io.BytesIO(raw)) as im:
            w, h = im.size
            if not safe_image_dimensions(w, h):
                return None
            feats = compute_features_from_pil(im)
        return {
            "label": label,
            "source_dataset": source,
            "source_license": lic,
            "image_sha256": img_sha,
            **feats,
        }
    except Exception:
        return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("ml/.datasets/image_forensics_zitacron.csv"))
    ap.add_argument("--per-class", type=int, default=400)
    ap.add_argument("--per-source-per-class", type=int, default=80)
    ap.add_argument("--seed", type=int, default=20261206)
    args = ap.parse_args()

    # Probe total row count
    splits = fetch_json(f"https://datasets-server.huggingface.co/splits?dataset={DATASET_ID}")
    # Sample spread offsets across the full 12.3M corpus to capture diverse source_datasets
    rng = random.Random(args.seed)
    offsets = sorted(rng.sample(range(0, 12_000_000, 10_000), 40))

    rows: list[dict] = []
    seen_hashes: set[str] = set()
    class_counts: Counter[int] = Counter()
    source_counts: Counter[tuple[str, int]] = Counter()
    if args.out.exists():
        with args.out.open(encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                sha = r.get("image_sha256", "")
                if sha and sha in seen_hashes:
                    continue
                if sha:
                    seen_hashes.add(sha)
                lbl = int(r["label"])
                src = r["source_dataset"]
                class_counts[lbl] += 1
                source_counts[(src, lbl)] += 1
                rows.append(r)

    for off in offsets:
        if class_counts[0] >= args.per_class and class_counts[1] >= args.per_class:
            break
        try:
            page = fetch_json(
                f"https://datasets-server.huggingface.co/rows?dataset={DATASET_ID}&config=default&split=train&offset={off}&length=100"
            )
        except Exception:
            continue

        candidates = []
        for item in page.get("rows", []):
            r = item.get("row", {})
            lbl = int(r.get("label", -1)) if str(r.get("label", "")).isdigit() else -1
            src = str(r.get("source_dataset") or "").strip()
            lic = str(r.get("source_license") or "").strip().lower()
            if lbl not in (0, 1) or lic not in ALLOWED_LICENSES or not src:
                continue
            if class_counts[lbl] >= args.per_class or source_counts[(src, lbl)] >= args.per_source_per_class:
                continue
            candidates.append(r)

        if not candidates:
            continue

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(process_row, r) for r in candidates[:20]]
            for fut in as_completed(futs):
                rec = fut.result()
                if not rec:
                    continue
                lbl = rec["label"]
                src = rec["source_dataset"]
                sha = rec["image_sha256"]
                if sha in seen_hashes:
                    continue
                if class_counts[lbl] >= args.per_class or source_counts[(src, lbl)] >= args.per_source_per_class:
                    continue
                seen_hashes.add(sha)
                class_counts[lbl] += 1
                source_counts[(src, lbl)] += 1
                rows.append(rec)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "label", "source_dataset", "source_license", "image_sha256",
        "width", "height", "ela_mean", "ela_std", "ela_high_ratio",
        "lap_mean", "lap_std", "flat_ratio", "sat_mean",
    ]
    with args.out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    prov = {
        "dataset_id": DATASET_ID,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "allowed_licenses": sorted(ALLOWED_LICENSES),
        "rows": len(rows),
        "class_counts": dict(class_counts),
        "unique_sources": len({r["source_dataset"] for r in rows}),
        "source_counts": {f"{s}:{c}": n for (s, c), n in sorted(source_counts.items())},
    }
    args.out.with_suffix(".provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.out}: {len(rows)} images across {prov['unique_sources']} sources (counts={dict(class_counts)})")


if __name__ == "__main__":
    main()
