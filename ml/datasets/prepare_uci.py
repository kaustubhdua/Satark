#!/usr/bin/env python3
"""Prepare official UCI PhiUSIIL URL and SMS corpora for SATARK trainers.

Raw datasets and generated files stay in ml/.datasets/ (ignored by Git).
Requires: pip install ucimlrepo pandas
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hostname(raw: object) -> str | None:
    """Normalize a URL or host to a validated ASCII hostname/IP literal."""
    value = str(raw or "").strip()
    if not value:
        return None
    candidate = value if "://" in value else "http://" + value
    try:
        parsed = urlsplit(candidate)
        # Accessing .port validates malformed and out-of-range port values.
        _ = parsed.port
        raw_host = parsed.hostname
    except ValueError:
        return None
    if not raw_host:
        return None

    host = raw_host.rstrip(".").lower()
    if host.startswith("www."):
        host = host[4:]
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        # Do not reinterpret malformed dotted-quad IPv4 literals as DNS names.
        if re.fullmatch(r"\d+(?:\.\d+){3}", host):
            return None

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not host or len(host) > 253:
        return None
    labels = host.split(".")
    if len(labels) < 2 or any(
        len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        return None
    return host


def write_lines(path: Path, values: set[str]) -> None:
    path.write_text("".join(value + "\n" for value in sorted(values)), encoding="utf-8")


def prepare(out_dir: Path, phiusiil_csv: Path | None = None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    provenance: dict = {
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "policy": "Only normalized derived files are written locally; upstream data is fetched through ucimlrepo or verified UCI CSV.",
        "sources": {},
        "outputs": {},
    }

    # PhiUSIIL: official UCI dataset 967. Original labels: 0 phishing, 1 legitimate.
    if phiusiil_csv is not None:
        import csv
        raw_urls = []
        raw_labels = []
        with phiusiil_csv.open(encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            cols = reader.fieldnames or []
            url_col = next((c for c in cols if str(c).strip().lower() == "url"), None)
            if url_col is None:
                raise ValueError(f"PhiUSIIL CSV has no URL column; found {cols}")
            label_col = next((c for c in cols if str(c).strip().lower() == "label"), cols[-1])
            for row in reader:
                raw_urls.append(row[url_col])
                raw_labels.append(row[label_col])
    else:
        try:
            from ucimlrepo import fetch_ucirepo
        except ImportError as exc:
            raise SystemExit("Install acquisition dependencies: python -m pip install ucimlrepo pandas") from exc
        phishing = fetch_ucirepo(id=967)
        features = phishing.data.features
        targets = phishing.data.targets
        url_col = next((c for c in features.columns if str(c).strip().lower() == "url"), None)
        if url_col is None:
            raise ValueError(f"UCI dataset 967 has no URL column; found {list(features.columns)}")
        label_col = next((c for c in targets.columns if str(c).strip().lower() == "label"), targets.columns[0])
        raw_urls = features[url_col]
        raw_labels = targets[label_col]

    phish_hosts: set[str] = set()
    benign_hosts: set[str] = set()
    invalid_urls = 0
    for raw_url, raw_label in zip(raw_urls, raw_labels):
        host = hostname(raw_url)
        if host is None:
            invalid_urls += 1
            continue
        label = str(raw_label).strip()
        if label in ("0", "0.0"):
            phish_hosts.add(host)
        elif label in ("1", "1.0"):
            benign_hosts.add(host)
    overlap = phish_hosts & benign_hosts
    phish_hosts -= overlap
    benign_hosts -= overlap

    phish_path = out_dir / "phiusiil_phishing_hosts.txt"
    benign_path = out_dir / "phiusiil_benign_hosts.txt"
    write_lines(phish_path, phish_hosts)
    write_lines(benign_path, benign_hosts)
    provenance["sources"]["uci_phiusiil_967"] = {
        "url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "doi": "10.17632/shwpxscxy2.1",
        "license": "CC BY 4.0",
        "original_label_mapping": {"0": "phishing", "1": "legitimate"},
        "unique_phishing_hosts": len(phish_hosts),
        "unique_benign_hosts": len(benign_hosts),
        "ambiguous_hosts_removed": len(overlap),
        "invalid_urls_removed": invalid_urls,
        "note": "Multiple URLs on one host collapse to one hostname; path-level signals are discarded.",
    }

    # SMS: use the privacy-minimized, CC BY 4.0 dataset committed with attribution.
    bundled_sms = Path(__file__).resolve().parent / "raw" / "uci_sms_spam_collection.tsv"
    if not bundled_sms.is_file():
        raise FileNotFoundError(f"Committed SMS dataset is missing: {bundled_sms}")
    sms_path = out_dir / "uci_sms.tsv"
    sms_path.write_bytes(bundled_sms.read_bytes())
    sms_rows = [line for line in sms_path.read_text(encoding="utf-8").splitlines() if "\t" in line]
    provenance["sources"]["uci_sms_spam_228"] = {
        "url": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        "doi": "10.24432/C5CC84",
        "license": "CC BY 4.0",
        "label_mapping": {"ham": "legitimate", "spam": "spam"},
        "rows": len(sms_rows),
        "bundled_copy": "ml/datasets/raw/uci_sms_spam_collection.tsv",
        "note": "Privacy-minimized committed copy; phone-like strings, email addresses and active URLs redacted. Historical English SMS benchmark, not modern smishing.",
    }

    for path in (phish_path, benign_path, sms_path):
        provenance["outputs"][path.name] = {
            "bytes": path.stat().st_size,
            "sha256": sha256(path),
        }
    (out_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return provenance


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=Path("ml/.datasets/uci"))
    parser.add_argument("--phiusiil-csv", type=Path, default=None)
    args = parser.parse_args()
    print(json.dumps(prepare(args.out_dir, phiusiil_csv=args.phiusiil_csv), indent=2))


if __name__ == "__main__":
    main()
