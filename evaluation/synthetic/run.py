#!/usr/bin/env python3
"""Run the shipped URL and message models over the synthetic stress sets.

SYNTHETIC DATA, NOT AN ACCURACY ESTIMATE. See evaluation/synthetic/generate.py.
Usage: python -m evaluation.synthetic.run [--write evaluation/synthetic/results.json]
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict

from evaluation.synthetic.generate import SEED, all_rows
from ml.inference import model_versions, score_host, score_message


def evaluate() -> dict:
    cells = defaultdict(lambda: {"n": 0, "flagged_elevated_or_high": 0, "flagged_high": 0, "abstained": 0})
    for row in all_rows():
        result = score_host(row["text"]) if row["kind"] == "url" else score_message(row["text"])
        cell = cells[(row["kind"], row["label"], row["category"])]
        cell["n"] += 1
        if result is None:
            cell["abstained"] += 1
            continue
        cell["flagged_elevated_or_high"] += result["band"] in {"elevated", "high"}
        cell["flagged_high"] += result["band"] == "high"
    rows = [{"kind": k[0], "label": k[1], "category": k[2], **v,
             "rate_elevated_or_high": round(v["flagged_elevated_or_high"] / v["n"], 4),
             "rate_high": round(v["flagged_high"] / v["n"], 4)} for k, v in sorted(cells.items())]
    return {"disclaimer": "SYNTHETIC maintainer-written stress sets; not real traffic and not an accuracy estimate.",
            "seed": SEED, "models": model_versions(), "cells": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write")
    args = parser.parse_args(argv)
    report = evaluate()
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.write:
        open(args.write, "w", encoding="utf-8").write(text)
    for cell in report["cells"]:
        print(f"{cell['kind']:8} {cell['label']:16} {cell['category']:16} n={cell['n']:3} elevated+={cell['rate_elevated_or_high']:.2f} high={cell['rate_high']:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
