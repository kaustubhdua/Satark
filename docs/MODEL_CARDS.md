# SATARK model cards

SATARK currently ships four local learned models: URL hostname, short-message, email wording and PDF structure.
They are advisory triage signals, not calibrated probabilities, malware verdicts or proof of compromise. Image learned
scoring is deliberately withheld because the former image dataset's licence and provenance could not be verified.

The browser and Python inference implementations use the same JSON artifacts and are checked for parity. Candidate
training is separate from production inference; no workflow promotes a candidate automatically.

## satark-url-host-v3 — hostname advisory

- **Task:** score the hostname only; URL path, query string and page content are not inspected by this model.
- **Training data:** UCI PhiUSIIL Phishing URL (Website), dataset ID 967, CC BY 4.0. Raw URLs are reduced locally to
  hostnames; ambiguous hosts are removed and 80,000 phishing plus 80,000 legitimate hosts are sampled.
- **Split:** 80/10/10 by registered domain, so a registered domain cannot cross train/validation/test partitions.
- **Test metrics:** ROC-AUC 0.9231; high-threshold recall 0.7001; high-threshold FPR 0.0089; elevated-threshold
  recall 0.7711 and FPR 0.0473.
- **Thresholds:** elevated 0.543105; high 1.877457.
- **Limitations:** hostname text only; no path/query, page content, reputation feed or popularity-list benchmark.
  It is an uncalibrated logit score and must be combined with deterministic URL parsing and other evidence.

## satark-message-v2 — short-message advisory

- **Task:** score short English SMS-like text.
- **Training data:** UCI SMS Spam Collection, dataset ID 228, CC BY 4.0. The committed derivative redacts phone-like
  strings, email addresses and active URLs. No third-party Kaggle/Hugging Face phishing-email mirror is used.
- **Training size:** 5,145 deduplicated examples; 515 held-out test examples (78 spam).
- **Split:** seeded random 80/10/10 after exact-duplicate removal. It is not source-disjoint.
- **Test metrics:** ROC-AUC 0.9776; high-threshold recall 0.9359; high-threshold FPR 0.0046; elevated-threshold
  recall 0.9487 and FPR 0.0481.
- **Thresholds:** elevated -3.116363; high -0.692535.
- **Limitations:** historical English SMS benchmark, not modern smishing coverage; no calibration claim and no
  source-disjoint split. Treat as a triage signal, not a probability or verdict.

## satark-email-v2 — email wording advisory

- **Task:** score the first 3,000 characters of English email body text.
- **Training data:** Apache SpamAssassin (Apache-2.0), Dizzzy0x00/LLMGen-Phishing-Email-Dataset (Apache-2.0) and
  darkknight25/phishing_benign_email_dataset (MIT).
- **Training size:** 6,160 deduplicated records.
- **Split:** five-fold stratified group evaluation with disjoint sender-domain/source groups.
- **Test metrics:** 1,256 held-out records; ROC-AUC 0.9715; high-threshold recall 0.8275; high-threshold FPR 0.0206.
- **Thresholds:** elevated -0.136931; high 2.611675.
- **Limitations:** English wording signal only; does not validate sender identity, MIME structure, SPF, DKIM or DMARC.
  It is not a probability or verdict. Pair it with header and URL inspection.

## satark-pdf-v2 — PDF structural advisory

- **Task:** score 21 static PDF structural/action features extracted without executing JavaScript or unpacking embedded
  payloads.
- **Training data:** CIC-Evasive-PDFMal2022 feature-only dataset. CIC permits redistribution with dataset and paper
  citation; attribution is recorded in `NOTICE.md`.
- **Training size:** 10,025 labelled raw rows; 2,602 duplicate feature rows and four conflicting-label vectors
  removed, leaving 7,419 unique vectors.
- **Split:** deduplicated stratified 70/15/15 (train=5,193, validation=1,113, test=1,113).
- **Test metrics:** ROC-AUC 0.9965; PR-AUC 0.9960; Brier 0.0222; high-threshold recall 0.8874; high-threshold FPR
  0.0033.
- **Thresholds:** elevated -0.009901; high 2.025290.
- **Limitations:** static structural cues only; does not detonate files, execute JavaScript or inspect embedded payloads.
  It does not replace sandboxed analysis.

## Image model withheld — no learned image score

The former `satark-image-v1` artifact (300 samples from `Hemg/AI-vs-Real-images`) was removed from active inference
and browser assets. Its source had no documented dataset card or verified licence, and its random split provided no
image-hash, near-duplicate, generator or source holdout. Its reported small-test result is not a basis for a product
claim.

Image review continues to calculate local SHA-256, metadata, ELA measurements and QR payloads, but it does not emit a
learned image-authenticity score. A replacement requires documented redistributable data, at least five distinct
source datasets per class held out by source, an untouched external benchmark, threshold/false-positive review,
model-card approval and browser/Python parity.

## Withdrawn model history

- `satark-url-host-v1` used a benign list with no documented licence.
- `satark-url-host-v2` used a Tranco composite with mixed provider terms, including CC BY-NC 4.0 and CC BY-SA 4.0
  inputs, and no recorded list ID. It was replaced by the UCI-only hostname model.
- `satark-message-v1` combined UCI SMS with a short-email mirror whose exact upstream rights were not established.
  It was replaced by the UCI-only SMS model.

## Promotion and release policy

1. Dataset source, exact version/snapshot, licence, label semantics, acquisition method and checksum must be recorded.
2. Duplicate and near-duplicate grouping must happen before train/validation/test splitting; use source, campaign,
   sender-domain or registered-domain groups where those identifiers exist.
3. Candidate evaluation must include a held-out test set untouched by threshold selection, plus an independent
   external benchmark where available.
4. Report ROC-AUC/PR-AUC, precision, recall, false-positive rate and calibration limitations at each operating
   threshold. Never describe a logit score as a probability.
5. Python and browser outputs must agree on the same seeded corpus and invalid-input cases.
6. Promotion is a reviewed code change with a matching registry entry, model card, licence notice and exact-SHA CI
   evidence. Candidate workflows only upload artifacts; they do not update production weights.


## Synthetic stress sets (not accuracy evidence)

`evaluation/synthetic/` holds maintainer-written, deterministic URL-host and SMS-style strings (see `generate.py`; results in `results.json`, reproduced by `python -m evaluation.synthetic.run`). They are templates, not real traffic, are never used for training, thresholds or any metric above, and must not be quoted as field accuracy. They are useful for naming behaviour. Current observations on the shipped models:

- `satark-message-v2` flagged every synthetic parcel-fee, KYC and prize scam text at the elevated band or above (high band for 30%-100% of the categories) and flagged none of the ordinary chat texts.
- `satark-url-host-v3` flagged all synthetic typosquat, subdomain-chain and hyphen-stuffing hosts, **and also 75% of benign-style `docs.<word>.<tld>` and 53% of `shop.<word>-<word>.<tld>` hosts** at the elevated band or above (53% and 20% at the high band), while flagging none of the plain `www.<word>.<tld>` hosts. The model appears to score common subdomain prefixes as risky because of its training mix. Treat a URL-model flag on a prefixed hostname as weak evidence and rely on the other URL checks; a better-balanced benign corpus is needed before this can be fixed, and it should be added through the promotion gate (`docs/MODEL_PROMOTION.md`).
