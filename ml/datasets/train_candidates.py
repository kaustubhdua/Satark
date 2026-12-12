#!/usr/bin/env python3
"""Train candidate artifacts from reviewed SATARK datasets.

Never overwrites the shipped model files. Large downloads and generated caches
remain under ml/.datasets/ (gitignored). Install:
  pip install numpy scikit-learn ucimlrepo
  pip install 'datasets[vision]' pillow
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def run(*args: str) -> None:
    print("\n$", " ".join(args), flush=True)
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-email", action="store_true")
    ap.add_argument("--skip-image", action="store_true")
    ap.add_argument("--include-phishtank", action="store_true", help="Use a user-keyed PhishTank verified-online feed")
    args = ap.parse_args()
    py = sys.executable

    run(py, "ml/datasets/prepare_uci.py", "--out-dir", "ml/.datasets/uci")
    if args.include_phishtank:
        run(py, "ml/datasets/download_phishtank.py")
        phish_file = ROOT / "ml/.datasets/uci/phiusiil_phishing_hosts.txt"
        feed_file = ROOT / "ml/.datasets/phishtank/phishtank_phishing_hosts.txt"
        combined = sorted(set(phish_file.read_text(encoding="utf-8").splitlines()) |
                          set(feed_file.read_text(encoding="utf-8").splitlines()))
        phish_file.write_text("".join(host + "\n" for host in combined), encoding="utf-8")
        provenance_path = ROOT / "ml/.datasets/uci/provenance.json"
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        provenance["sources"]["phishtank_verified_online"] = {
            "provider_documentation": "https://phishtank.org/developer_info.php",
            "license": "Provider terms; review before redistribution",
            "rows_retained_as_hosts": len(feed_file.read_text(encoding="utf-8").splitlines()),
            "raw_url_values_retained": False,
            "separate_provenance": "ml/.datasets/phishtank/provenance.json",
        }
        provenance["outputs"][phish_file.name] = {
            "bytes": phish_file.stat().st_size,
            "sha256": hashlib.sha256(phish_file.read_bytes()).hexdigest(),
        }
        provenance_path.write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    phish_source = "UCI PhiUSIIL (ID 967), CC BY 4.0; original label 0 = phishing"
    if args.include_phishtank:
        phish_source += " + PhishTank verified-online host feed; user-keyed provider feed, local-only"
    run(py, "ml/train_url_model.py",
        "--phish", "ml/.datasets/uci/phiusiil_phishing_hosts.txt",
        "--benign", "ml/.datasets/uci/phiusiil_benign_hosts.txt",
        "--out", "ml/candidates/url-host-candidate.json",
        "--phish-source", phish_source,
        "--benign-source", "UCI PhiUSIIL (ID 967), CC BY 4.0; original label 1 = legitimate")
    run(py, "ml/train_message_model.py",
        "--data", "ml/datasets/raw/uci_sms_spam_collection.tsv",
        "--out", "ml/candidates/message-candidate.json")
    run(py, "ml/train_pdf_v2.py",
        "--csv", "ml/datasets/raw/PDFMalware2022.csv",
        "--out", "ml/candidates/pdf-candidate.json")

    if not args.skip_email:
        run(py, "ml/datasets/download_zenodo_email.py")
        run(py, "ml/train_email_model.py",
            "--data", "ml/.datasets/email/email_zenodo_sanitized.csv",
            "--out", "ml/candidates/email-candidate.json",
            "--source", "Zenodo Phishing-Email-Detection-Dataset 2025, DOI 10.5281/zenodo.17314806, CC BY 4.0; body,label; positive combines spam/scam/phishing")

    if not args.skip_image:
        run(py, "ml/datasets/prepare_image_corpus.py",
            "--per-class", "5000", "--per-source-per-class", "1000", "--max-scan", "500000")
        run(py, "ml/train_image_model.py",
            "--cache", "ml/.datasets/image_forensics_zitacron.csv",
            "--out", "ml/candidates/image-candidate.json")

    print("\nCandidate models created. Do not promote them until source-held-out, external, calibration, false-positive and inference-parity checks pass.")


if __name__ == "__main__":
    main()
