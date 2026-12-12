# SATARK model cards

SATARK currently ships three local learned models: short-message, email and PDF-structure scoring. They are advisory
triage signals, not calibrated probabilities, malware verdicts or proof of compromise. URL and image learned scores
are deliberately withheld while their previous training data rights/provenance are resolved.

The browser and Python inference implementations use the same JSON artifacts and are checked for parity. Candidate
training is separate from production inference; no workflow promotes a candidate automatically.

## satark-message-v1 — short-message advisory

- **Task:** score short English SMS-like text and very short email wording.
- **Training data:** UCI SMS Spam Collection (CC BY 4.0) plus records shorter than 400 characters from
  `sahith002/phishing-email-dataset`. The Hugging Face dataset card declares LGPL-3.0, but identifies the data as a
  direct copy of a Kaggle dataset whose original terms still need verification. See `NOTICE.md`.
- **Training size:** 9,094 deduplicated records; 910 held-out test records.
- **Split:** seeded random 80/10/10 after exact-duplicate removal. It is not source/campaign-disjoint.
- **Test metrics:** ROC-AUC 0.9942; high-threshold recall 0.8170; high-threshold FPR 0.0015.
- **Thresholds:** elevated -1.023767; high 2.281708.
- **Limitations:** historical SMS and short-message data; predominantly English; not modern smishing coverage; not a
  calibrated probability. A UCI-only SMS candidate is built separately to remove dependence on the Kaggle-mirror
  component. Do not treat the current model as fully rights-cleared for commercial redistribution until the upstream
  source terms are confirmed or the UCI-only replacement is promoted.

## satark-email-v2 — email wording advisory

- **Task:** score the first 3,000 characters of English email body text.
- **Training data:** Apache SpamAssassin (Apache-2.0), Dizzzy0x00/LLMGen-Phishing-Email-Dataset (Apache-2.0) and
  darkknight25/phishing_benign_email_dataset (MIT).
- **Training size:** 6,160 deduplicated records.
- **Split:** five-fold stratified group evaluation with disjoint sender-domain/source groups.
- **Test metrics:** 1,256 held-out records; ROC-AUC 0.9715; high-threshold recall 0.8275; high-threshold FPR 0.0206.
- **Thresholds:** elevated -0.136931; high 2.611675.
- **Limitations:** English wording signal only; does not validate sender identity, MIME structure, SPF, DKIM or DMARC.
  Pair it with header and URL inspection. It is not a probability or verdict.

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

## URL model withheld — no learned URL score

The former `satark-url-host-v1` used a benign list with no documented licence. `satark-url-host-v2` used a Tranco
composite list whose providers have mixed terms, including CC BY-NC 4.0 and CC BY-SA 4.0 inputs; the exact list ID
was not recorded in the artifact metadata. Both artifacts were removed from Python inference and browser assets.
The model registry preserves their withdrawal records.

Deterministic URL checks remain available (malformed URL, embedded credentials, IP host, non-default port, risky
download extension, HTTP, shortener and internationalized-domain cues). No learned hostname score is emitted.

A UCI PhiUSIIL-only candidate build is available in `.github/workflows/ml-licensed-candidates.yml`. It uses the
CC BY 4.0 dataset, reduces raw URLs to hostnames locally and splits by registered domain. The candidate is not
production until its held-out metrics, false-positive behavior, provenance, threshold and browser/Python parity have
been reviewed.

## Image model withheld — no learned image score

The former `satark-image-v1` artifact (300 samples from `Hemg/AI-vs-Real-images`) was removed from active inference
and browser assets. Its source had no documented dataset card or verified licence, and its random split provided no
image-hash, near-duplicate, generator or source holdout. Its reported small-test result is not a basis for a product
claim.

Image review continues to calculate local SHA-256, metadata, ELA measurements and QR payloads, but it does not emit a
learned image-authenticity score. A replacement requires documented redistributable data, at least five distinct
source datasets per class held out by source, an untouched external benchmark, threshold/false-positive review,
model-card approval and browser/Python parity.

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
