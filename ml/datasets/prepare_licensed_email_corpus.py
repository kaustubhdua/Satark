#!/usr/bin/env python3
"""Combine Apache SpamAssassin (Apache-2.0), darkknight25/phishing_benign_email_dataset (MIT),
and Dizzzy0x00/LLMGen-Phishing-Email-Dataset (Apache-2.0) into a deduplicated,
sender/source-grouped email corpus for leakage-resistant training and evaluation.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import urllib.request
from collections import Counter
from pathlib import Path


def fetch_hf_rows(dataset: str, max_rows: int = 3000) -> list[dict]:
    out: list[dict] = []
    offset = 0
    while offset < max_rows:
        url = (
            f"https://datasets-server.huggingface.co/rows?dataset={dataset}"
            f"&config=default&split=train&offset={offset}&length=100"
        )
        try:
            data = json.loads(urllib.request.urlopen(url, timeout=15).read().decode("utf-8"))
        except Exception:
            break
        batch = data.get("rows", [])
        if not batch:
            break
        for item in batch:
            out.append(item.get("row", {}))
        if len(batch) < 100:
            break
        offset += 100
    return out


def main() -> None:
    seen: set[str] = set()
    rows: list[dict] = []
    counts: Counter[tuple[str, int]] = Counter()

    def add_row(sender: str, subject: str, body: str, label: int, source: str, lic: str) -> None:
        combined = f"{subject}\n{body}".strip()
        if len(combined) < 20 or label not in (0, 1):
            return
        norm = re.sub(r"\s+", " ", combined).strip().lower()
        h = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()
        if h in seen:
            return
        seen.add(h)
        rows.append({
            "sender": sender[:200],
            "subject": subject[:300],
            "body": body[:12000],
            "label": label,
            "source": source,
            "license": lic,
        })
        counts[(source, label)] += 1

    # 1. Apache SpamAssassin Public Corpus (4,046 real RFC-2822 emails)
    sa_path = Path("ml/.datasets/spamassassin/spamassassin_emails.csv")
    if sa_path.exists():
        with sa_path.open(encoding="utf-8", errors="replace", newline="") as f:
            for r in csv.DictReader(f):
                add_row(
                    r.get("sender_domain", "spamassassin"),
                    r.get("subject", ""),
                    r.get("body", ""),
                    int(r["label"]),
                    r.get("corpus", "spamassassin"),
                    "Apache-2.0",
                )

    # 2. darkknight25/phishing_benign_email_dataset (MIT)
    for r in fetch_hf_rows("darkknight25/phishing_benign_email_dataset", max_rows=3000):
        lbl_str = str(r.get("label", "")).strip().lower()
        if lbl_str in ("phishing", "spam", "1", "true"):
            lbl = 1
        elif lbl_str in ("benign", "ham", "legitimate", "safe", "0", "false"):
            lbl = 0
        else:
            continue
        add_row(
            str(r.get("spoofed_sender") or "darkknight25"),
            str(r.get("subject") or ""),
            str(r.get("body") or ""),
            lbl,
            "darkknight25/phishing_benign_email_dataset",
            "MIT",
        )

    # 3. Dizzzy0x00/LLMGen-Phishing-Email-Dataset (Apache-2.0) — keep Latin-script emails with sender domain
    for r in fetch_hf_rows("Dizzzy0x00/LLMGen-Phishing-Email-Dataset", max_rows=3000):
        raw_lbl = str(r.get("label", "")).strip()
        if raw_lbl not in ("0", "1"):
            continue
        content = str(r.get("content") or "")
        ascii_words = re.findall(r"[a-zA-Z]{2,}", content)
        if len(ascii_words) < 12:
            continue
        m_dom = re.search(r"@([A-Za-z0-9.\-]+)", content)
        snd = m_dom.group(0).lower() if m_dom else "llmgen_unknown"
        add_row(
            snd,
            "",
            content,
            int(raw_lbl),
            "Dizzzy0x00/LLMGen-Phishing-Email-Dataset",
            "Apache-2.0",
        )

    out_path = Path("ml/.datasets/email_licensed_merged.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["sender", "subject", "body", "label", "source", "license"])
        writer.writeheader()
        writer.writerows(rows)

    prov = {
        "rows": len(rows),
        "counts_by_source_and_label": {f"{s}:{l}": n for (s, l), n in sorted(counts.items())},
    }
    out_path.with_suffix(".provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    print("Prepared", out_path, json.dumps(prov, indent=2))


if __name__ == "__main__":
    main()
