#!/usr/bin/env python3
"""Fetch AI-generated images labelled by generator from Rapidata's per-model preference datasets.

Each dataset below is CDLA-Permissive-2.0 (checked on its Hugging Face card) and holds pairs of images made
by named text-to-image models. One parquet shard per dataset is read; images are saved under
ml/.datasets/image-v2/rapidata-gen/files/ (gitignored) with a manifest in the format of fetch_image_sources.py.
The generator name comes from the dataset's model1/model2 columns; the group key is a hash of the prompt, so
the trainer can keep one prompt's images in one split. Label is always 1 (AI-generated).

    python ml/datasets/fetch_rapidata_generators.py --per-generator 300
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "ml" / ".datasets" / "image-v2"
SOURCE = "rapidata-gen"
LICENCE = "CDLA-Permissive-2.0"
FIELDS = ["source", "item_id", "label", "group", "generator", "licence", "url", "bytes", "sha256", "path", "attribution"]
DATASETS = (
    "Imagen4_t2i_human_preference", "Seedream-3_t2i_human_preference", "Flux-2-pro_t2i_human_preference",
    "OpenAI-4o_t2i_human_preference", "Ideogram-V2_t2i_human_preference", "Recraft-v3-24-7-25_t2i_human_preference",
    "HunyuanImage-2.1_t2i_human_preference", "Hidream_t2i_human_preference", "OpenGVLab_Lumina_t2i_human_preference",
    "Reve-AI-Halfmoon_t2i_human_preference", "xAI_Aurora_t2i_human_preferences", "Runway_Frames_t2i_human_preferences",
)
UA = {"User-Agent": "satark-dataset-fetcher/1.0"}


def get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=600) as r:
        return r.read()


def family(model: str) -> str:
    """Normalise a model name to its generator family (all versions of one vendor's model together)."""
    m = model.lower()
    for key, name in (("imagen", "imagen"), ("seedream", "seedream"), ("flux", "flux"), ("gpt", "openai"),
                      ("4o", "openai"), ("dall", "openai"), ("ideogram", "ideogram"), ("recraft", "recraft"),
                      ("hunyuan", "hunyuan"), ("hidream", "hidream"), ("lumina", "lumina"), ("reve", "reve"),
                      ("halfmoon", "reve"), ("aurora", "aurora"), ("grok", "aurora"), ("runway", "runway"),
                      ("frames", "runway"), ("midjourney", "midjourney"), ("stable", "stable-diffusion"),
                      ("sd", "stable-diffusion"), ("qwen", "qwen"), ("kolors", "kolors"), ("luma", "luma"),
                      ("janus", "janus"), ("nano", "gemini"), ("gemini", "gemini"), ("bagel", "bagel")):
        if key in m:
            return name
    return re.sub(r"[^a-z0-9]+", "-", m).strip("-") or "unknown"


def main() -> int:
    import pyarrow.parquet as pq

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--per-generator", type=int, default=300, help="cap of distinct images per model name")
    ap.add_argument("--max-shards", type=int, default=8)
    a = ap.parse_args()
    files = OUT / SOURCE / "files"
    files.mkdir(parents=True, exist_ok=True)
    manifest = OUT / SOURCE / "manifest.csv"
    rows: dict[str, dict] = {}
    if manifest.is_file():
        with manifest.open(encoding="utf-8", newline="") as fh:
            rows = {r["item_id"]: r for r in csv.DictReader(fh)}
    for name in DATASETS:
        repo = "Rapidata/" + name
        info = json.loads(get(f"https://huggingface.co/api/datasets/{repo}"))
        lic = [t for t in info.get("tags", []) if t.startswith("license:")]
        if lic != ["license:cdla-permissive-2.0"]:
            print(f"skip {repo}: licence {lic}", flush=True)
            continue
        rev = info["sha"]
        shards = sorted(s["rfilename"] for s in info["siblings"] if s["rfilename"].endswith(".parquet"))
        # Distinct images per model name across all datasets; the same picture recurs in many pairs.
        taken: dict[str, int] = {}
        for r in rows.values():
            model = r["generator"].split(":", 1)[1]
            taken[model] = taken.get(model, 0) + 1
        subject = None
        for shard in shards[: a.max_shards]:
            url = f"https://huggingface.co/datasets/{repo}/resolve/{rev}/{shard}"
            cache = OUT / SOURCE / "shards" / (name + "-" + Path(shard).name)
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(get(url))
            table = pq.read_table(cache, columns=["prompt", "image1", "image2", "model1", "model2"]).to_pylist()
            cache.unlink()
            counts: dict[str, int] = {}
            for row in table:
                counts[row["model1"]] = counts.get(row["model1"], 0) + 1
                counts[row["model2"]] = counts.get(row["model2"], 0) + 1
            subject = subject or max(counts, key=counts.get)
            for row in table:
                for side in ("1", "2"):
                    img, model = row["image" + side], str(row["model" + side])
                    data = img.get("bytes") if isinstance(img, dict) else None
                    if not data or taken.get(model, 0) >= a.per_generator:
                        continue
                    sha = hashlib.sha256(data).hexdigest()
                    item_id = sha[:24]
                    if item_id in rows:
                        continue
                    ext = "png" if data[:4] == b"\x89PNG" else "jpg" if data[:2] == b"\xff\xd8" else "webp" if data[8:12] == b"WEBP" else "bin"
                    if ext == "bin" or len(data) > 12 * 1024 * 1024:
                        continue
                    rel = Path(SOURCE) / "files" / f"{item_id}.{ext}"
                    (OUT / rel).write_bytes(data)
                    rows[item_id] = {"source": SOURCE, "item_id": item_id, "label": 1,
                                     "group": "prompt:" + hashlib.sha256(str(row["prompt"]).encode()).hexdigest()[:16],
                                     "generator": family(model) + ":" + model, "licence": LICENCE, "url": url,
                                     "bytes": len(data), "sha256": sha, "path": rel.as_posix(),
                                     "attribution": f"{repo}@{rev} (Rapidata, {LICENCE})"}
                    taken[model] = taken.get(model, 0) + 1
            if taken.get(subject, 0) >= a.per_generator:
                break
        print(f"{repo}: subject {subject} {taken.get(subject, 0)}; total {len(rows)}", flush=True)
        with manifest.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS); w.writeheader(); w.writerows(rows[k] for k in sorted(rows))
    print(json.dumps({"images": len(rows)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
