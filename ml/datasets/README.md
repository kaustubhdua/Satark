# SATARK ML datasets and retraining

This directory is the source of truth for training-data provenance, acquisition and reproducible preparation. The machine-readable registry is [catalog.json](catalog.json).

**Important:** not every listed source is approved for training. A source marked research-only, access-by-request, mixed licence or unclear licence must not be copied into SATARK or used to produce distributable model weights until its exact terms are checked. Counts are identified as committed-file counts or upstream source-reported counts.

## Data already committed

| File | Records in committed file | Label distribution | Use |
|---|---:|---|---|
| [raw/uci_sms_spam_collection.tsv](raw/uci_sms_spam_collection.tsv) | 5,574 | 4,827 ham / 747 spam | Existing SMS/message trainer |
| [raw/PDFMalware2022.csv](raw/PDFMalware2022.csv) | 10,025 | 5,557 malicious / 4,468 benign | Existing PDF structural trainer |
| [raw/uci_phishing_websites_327.arff](raw/uci_phishing_websites_327.arff) | 11,055 | 4,898 phishing / 6,157 legitimate | Historical page-feature benchmark only |

### SMS provenance

UCI SMS Spam Collection (Almeida & Hidalgo, 2011), DOI [10.24432/C5CC84](https://doi.org/10.24432/C5CC84), CC BY 4.0. The committed TSV is a privacy-minimized derivative: 447 phone-like strings, 7 email addresses and 108 URLs were redacted/neutralized. See [raw/README.md](raw/README.md) for attribution and preparation details. This is a historic English SMS baseline, not a representative modern smishing corpus.

Train it directly:

    python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv --out ml/candidates/message-candidate.json

### PDF provenance

CIC-Evasive-PDFMal2022, from the Canadian Institute for Cybersecurity. CIC explicitly permits redistribution, republication and mirroring when the dataset and paper are cited. The committed CSV is a feature table only; no PDF binaries or malware samples are included. The official page reports 10,025 records; the public mirror contained one unlabeled `NaN` row in its final label column. That malformed row was excluded; the committed feature table contains 10,025 labelled rows (5,557 malicious / 4,468 benign) with 10,025 unique filename hashes, matching the official record count.

Citation: Maryam Issakhani, Princy Victor, Ali Tekeoglu, and Arash Habibi Lashkari, “PDF Malware Detection Based on Stacking Learning,” ICISSP, February 2022. Official source: https://www.unb.ca/cic/datasets/pdfmal-2022.html.

Train it directly:

    python ml/train_pdf_v2.py --csv ml/datasets/raw/PDFMalware2022.csv --out ml/candidates/pdf-candidate.json

## Large sources with reproducible acquisition

### URL / host model

- **UCI PhiUSIIL (ID 967):** 235,795 URL rows; source labels are 0 = phishing and 1 = legitimate; CC BY 4.0. The current URL model consumes hostnames, so \`prepare_uci.py\` parses URLs offline, derives hostnames, removes ambiguous hosts that appear under both labels and records SHA-256 provenance.
- **Mendeley URL-Phish:** 111,660 unique URLs (100,000 benign / 11,660 phishing), CC BY 4.0 according to the NLM dataset catalogue. Candidate for an additional raw-URL training/transfer benchmark after its schema and downloadable files are verified.
- **CIC-Trap4Phish 2025:** 1,048,576 URL strings plus QR images and multi-format attachment data. Official CIC describes the data but download requires its request form; this PR does not bypass that process.
- **PhishTank:** official verified-online phishing feed. Commercial use of its Data is allowed under provider terms, but automated downloads require an application key and a descriptive User-Agent. Do not scrape or commit active URLs. Provider docs: https://phishtank.org/developer_info.php.

Prepare UCI host lists and provenance:

    python ml/datasets/prepare_uci.py --out-dir ml/.datasets/uci
    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt --out ml/candidates/url-host-candidate.json

The host model drops URL paths, query strings and per-URL context. A hostname-only model cannot learn path-based signals. Keep registered-domain-disjoint evaluation and add a separately collected, time-held-out test set before promotion.

### Email model

- **Zenodo Phishing-Email-Detection-Dataset (2025):** merged nine-corpus CSV, 391 MB, plus a balanced 358.8 MB version. Zenodo records CC BY 4.0 and published MD5 checksums. The merged source has \`body,label\`; label 0 is safe and label 1 combines spam, scams and phishing. It is not a phishing-only label.
- Cambridge Cybercrime Centre phishing, 419 and spam collections are valuable historical sources, but access and terms must be arranged with the provider.
- Hugging Face aggregate datasets are leads, not blanket permission. Verify each component's terms and label semantics.

Download the Zenodo merged corpus, verify MD5, redact URLs/emails/phone-like strings/IP addresses, deduplicate and write a local sanitized CSV:

    python ml/datasets/download_zenodo_email.py
    python ml/train_email_model.py --data ml/.datasets/email/email_zenodo_sanitized.csv --out ml/candidates/email-candidate.json

The raw 391 MB CSV is deleted after successful conversion unless \`--keep-raw\` is supplied. The sanitized output and provenance remain in ignored \`ml/.datasets/\`. The body-only Zenodo source has no sender/source identifiers, so the email trainer records a seeded random split rather than claiming sender/campaign isolation. When a future corpus includes sender or source fields, the trainer uses stratified group folds.

### Image model

- **Zitacron/real-vs-ai-corpus:** 12,336,207 rows (~1.79 TB), CC BY 4.0 dataset card; each row includes \`label\`, \`source_dataset\` and \`source_license\`. The card identifies 17 upstream sources and row-level licence metadata.
- **TheKernel01/AIGC-Detection-Benchmark:** 125,026 images, Apache 2.0, but it is a single test split explicitly intended only for external evaluation. Do not train on it.
- [Community Forensics](https://huggingface.co/datasets/OwensLab/CommunityForensics): 2.7M generated images from 4,803 generators, CC BY 4.0 with a research-purpose restriction in its card and per-generator licences. Do not use it for a commercial model without additional rights.

The image preparer streams a bounded subset, allows only CC BY 4.0 / Apache 2.0 / MIT rows, deduplicates image pixels, caps samples per source and stores compact feature rows plus source/licence/hash metadata. It does not download or commit the full 1.79 TB corpus.

    python -m pip install "datasets[vision]" pillow numpy scikit-learn
    python ml/datasets/prepare_image_corpus.py --per-class 5000 --per-source-per-class 1000 --max-scan 500000
    python ml/train_image_model.py --cache ml/.datasets/image_forensics_zitacron.csv --out ml/candidates/image-candidate.json

The image trainer uses \`StratifiedGroupKFold\` with upstream source groups kept disjoint across train/validation/test. This is still an experimental low-dimensional ELA/pixel-feature model, not a state-of-the-art forensic detector. The external 125k AIGC benchmark must remain untouched until final evaluation.

### Optional current PhishTank feed

PhishTank publishes verified-and-online phishing URLs in an hourly feed. Automated bulk download requires your own application key and a descriptive User-Agent. The optional SATARK downloader keeps only hostnames and never stores or visits active URL strings:

    # Set PHISHTANK_APP_KEY in your shell/session; do not commit it.
    python ml/datasets/download_phishtank.py

Use the resulting `ml/.datasets/phishtank/phishtank_phishing_hosts.txt` as an additional phishing-host source. The provider's terms and download limits apply; do not redistribute the feed or derived lists unless permitted. You can pass `--include-phishtank` to the candidate orchestrator to add these hosts to the UCI phishing list before URL training.

## One-command candidate training

Install dependencies:

    python -m pip install numpy scikit-learn ucimlrepo
    python -m pip install "datasets[vision]" pillow

Then run:

    python ml/datasets/train_candidates.py

This prepares UCI URL hosts, trains URL/SMS/PDF candidates, downloads and sanitizes the Zenodo email corpus, and streams a bounded image sample before training image candidates. Use \`--skip-email\` or \`--skip-image\` to omit the large downloads.

All outputs are candidate JSON files under \`ml/candidates/*-candidate.json\`. The script does not overwrite shipped production model files.

## Model promotion gates

Do not replace any shipped model because a candidate has a higher random-split accuracy. Before promotion:

1. Verify each source's exact licence, revision, attribution and row-level licence where applicable.
2. Remove exact and near duplicates before splitting; preserve campaign, sender, registered-domain, generator or source groups where available.
3. Keep an untouched external test set. Never train on the AIGC external benchmark.
4. Report ROC-AUC, PR-AUC, class-wise precision/recall/F1, confusion matrix, calibration, and recall at operational false-positive rates (e.g. 0.1%, 1%).
5. Tune thresholds on validation data only; do not choose thresholds on the test set.
6. Test on newer/time-held-out samples and measure distribution shift.
7. Verify Python/JavaScript feature parity on raw inputs, not just a hand-written fixture.
8. Keep a model card with dataset hashes, label mapping, split manifest, model parameters, metrics and known limitations.

## Safety and repository hygiene

- Never commit raw malware, APKs, suspicious PDFs, private emails, active phishing URLs, image corpora or API keys.
- Never visit a URL from a phishing corpus. Treat all URL strings as inert text.
- Never execute malware or documents. Use static extracted feature tables and isolated analysis infrastructure.
- Large downloads, raw email corpora and image caches belong under \`ml/.datasets/\`, which is gitignored.
- Mixed or unclear licence sources stay in the registry as leads only; they are not approved training inputs.
- Model scores are advisory signals, not calibrated probabilities or final security verdicts.


### UCI Phishing Websites feature benchmark

The committed ARFF file contains 11,055 historical labelled records from UCI dataset #327 (Mohammad & McCluskey, DOI 10.24432/C51W2X), under CC BY 4.0. Label `-1` means phishing and `1` means legitimate. It has 30 page/URL/domain indicators, not raw URLs. The current SATARK URL model consumes hostnames only, so this dataset is deliberately **not** wired into that trainer. It is a reproducible benchmark source for a future page-feature model.

The table has 5,270 duplicate rows and 64 feature vectors associated with conflicting labels. The manifest keeps identical feature vectors in the same deterministic split and records conflicts. This dataset is historical (the source paper is from 2012), and it must not be used to claim current phishing detection accuracy or independent campaign-level generalization.

Attribution and source details: [raw/README.md](raw/README.md).
