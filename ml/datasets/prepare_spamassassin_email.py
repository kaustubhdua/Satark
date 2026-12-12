#!/usr/bin/env python3
"""Prepare a deduplicated, sender-domain-annotated email CSV from the Apache SpamAssassin public corpus.

Reads the compressed .tar.bz2 archives directly without extracting attachments to disk.
"""
from __future__ import annotations

import csv
import email
import hashlib
import html
import json
import re
import tarfile
from email import policy
from pathlib import Path

ARCHIVES = [
    ("easy_ham.tar.bz2", 0, "spamassassin_easy_ham"),
    ("hard_ham.tar.bz2", 0, "spamassassin_hard_ham"),
    ("spam_2.tar.bz2", 1, "spamassassin_spam_2"),
]

TAG_RE = re.compile(r"<[^>]+>")
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)


def extract_body(msg: email.message.EmailMessage) -> tuple[str, bool]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() != "text":
                continue
            disp = str(part.get_content_disposition() or "").lower()
            if disp == "attachment":
                continue
            try:
                payload = part.get_content()
            except Exception:
                raw = part.get_payload(decode=True) or b""
                payload = raw.decode("utf-8", errors="replace")
            if not isinstance(payload, str):
                continue
            if part.get_content_subtype() == "html":
                html_parts.append(payload)
            else:
                plain_parts.append(payload)
    else:
        try:
            payload = msg.get_content()
        except Exception:
            raw = msg.get_payload(decode=True) or b""
            payload = raw.decode("utf-8", errors="replace")
        if isinstance(payload, str):
            if msg.get_content_subtype() == "html":
                html_parts.append(payload)
            else:
                plain_parts.append(payload)

    has_html = bool(html_parts)
    if plain_parts:
        text = "\n".join(plain_parts)
    elif html_parts:
        raw_html = "\n".join(html_parts)
        text = html.unescape(TAG_RE.sub(" ", raw_html))
    else:
        text = ""
    return re.sub(r"\s+", " ", text).strip(), has_html


def sender_addr_domain(val: str) -> str:
    m = re.search(r"@([A-Za-z0-9.\-]+)", val or "")
    return m.group(1).lower() if m else "unknown"


def main() -> None:
    base = Path("ml/.datasets/spamassassin")
    out_csv = base / "spamassassin_emails.csv"
    seen: set[str] = set()
    rows: list[dict] = []
    archive_hashes: dict[str, str] = {}

    for filename, label, split_name in ARCHIVES:
        arch = base / filename
        if not arch.exists():
            raise SystemExit(f"Missing archive: {arch}")
        archive_hashes[filename] = hashlib.sha256(arch.read_bytes()).hexdigest()
        with tarfile.open(arch, "r:bz2") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if member.name.endswith("/cmds") or member.name.endswith("cmds"):
                    continue
                f = tf.extractfile(member)
                if f is None:
                    continue
                raw = f.read()
                try:
                    msg = email.message_from_bytes(raw, policy=policy.default)
                except Exception:
                    continue
                sender = str(msg.get("From", "") or "")
                reply_to = str(msg.get("Reply-To", "") or "")
                subject = str(msg.get("Subject", "") or "")
                body, has_html = extract_body(msg)
                combined = f"{subject}\n{body}".strip()
                if len(combined) < 20:
                    continue
                norm_hash = hashlib.sha256(combined.lower().encode("utf-8", errors="replace")).hexdigest()
                if norm_hash in seen:
                    continue
                seen.add(norm_hash)
                from_dom = sender_addr_domain(sender)
                reply_dom = sender_addr_domain(reply_to) if reply_to else ""
                rows.append({
                    "sender": sender[:200],
                    "sender_domain": from_dom,
                    "subject": subject[:300],
                    "body": body[:12000],
                    "label": label,
                    "corpus": split_name,
                    "has_html": int(has_html),
                    "url_count": len(URL_RE.findall(combined)),
                    "reply_to_mismatch": int(bool(reply_dom and from_dom != "unknown" and reply_dom != from_dom)),
                })

    with out_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["sender", "sender_domain", "subject", "body", "label", "corpus", "has_html", "url_count", "reply_to_mismatch"],
        )
        writer.writeheader()
        writer.writerows(rows)

    pos = sum(1 for r in rows if r["label"] == 1)
    neg = sum(1 for r in rows if r["label"] == 0)
    prov = {
        "source": "Apache SpamAssassin Public Corpus (20030228_easy_ham, 20030228_hard_ham, 20050311_spam_2)",
        "url": "https://spamassassin.apache.org/old/publiccorpus/",
        "license": "Apache-2.0 / Public Corpus",
        "archive_sha256": archive_hashes,
        "deduplicated_rows": len(rows),
        "ham_rows": neg,
        "spam_rows": pos,
    }
    (base / "provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    print(f"Prepared {out_csv}: {len(rows)} deduplicated emails (ham={neg}, spam={pos})")


if __name__ == "__main__":
    main()
