# Models

Two learned models ship as plain JSON weight tables in `ml/models/` (copied byte-for-byte to
`web/src/lib/models/`). The browser and Python score identically; `tests/` checks parity to 1e-9. Scores are advisory
triage signals, never calibrated probabilities or safety verdicts.

| Model | Name | Training examples | Test ROC-AUC | Recall (high) | False-positive rate (high) |
|---|---|---:|---:|---:|---:|
| E-mail | `satark-email-v2` | 6,160 | 0.9715 | 0.8275 | 0.0206 |
| PDF structure | `satark-pdf-v2` | 7,419 | 0.9965 | 0.8874 | 0.0033 |

Held-out metrics come from each active model file's `metrics` block. Data sources and terms are in `NOTICE.md`.
The former `satark-url-host-v1/v2`, `satark-image-v1` and `satark-message-v1` artifacts were withdrawn from
inference and distribution. URL-v2 used a Tranco composite with mixed provider terms and no recorded list ID; the
image source had no documented licence; and the short-message model used a mirror whose exact upstream rights were
not established. Deterministic URL checks, local image metadata/ELA/QR signals and email/PDF learned scoring remain
available, but no learned URL, image or short-message score is emitted. The candidate workflow trains UCI-only URL
and SMS models; neither is promoted automatically. A future image model still requires approved redistributable data,
at least five distinct sources per class, an untouched external benchmark and browser/Python parity.

## Additional committed research data

`ml/datasets/raw/uci_phishing_websites_327.arff` adds the UCI Phishing Websites benchmark (11,055 rows; 30 page/URL indicators; CC BY 4.0; DOI 10.24432/C51W2X). It is not a hostname-only URL model training input. The manifest records its checksum, label counts, duplicate feature vectors and conflicting labels. See [dataset documentation](datasets/README.md).

## Retraining

Trainers take reviewed local data files and write a new JSON artifact. Copy a new artifact into `web/src/lib/models/`
only after regenerating the parity fixture (`scripts/generate_model_parity_fixture.py`) and checking held-out metrics.

```text
python ml/train_url_model.py --phish <hosts.txt> --benign <hosts.txt> [--per-class N] [--out PATH]
python ml/train_message_model.py --data <dataset>
python ml/train_email_model.py --data <dataset>
python ml/train_pdf_model.py --data <feature-csv>
python ml/train_image_model.py --cache <feature-csv>
```

The prior URL models were withdrawn rather than carried forward because their benign-list rights were not established.
The new candidate workflow uses only UCI PhiUSIIL (CC BY 4.0) and applies registered-domain-disjoint splits.

## Checks run on 2026-12-05

- **Unseen data, e-mail/message model.** 3,000 spam and 3,000 legitimate e-mails from the public Enron-Spam corpus
  (`MWiechmann/enron_spam_data`), none used in training: ROC-AUC 0.9975. 98.7% of the spam scored elevated or high,
  and 2.9% of legitimate mail scored elevated or high (0.8% high). Enron is bulk spam from 2005, not modern phishing,
  so this shows the model generalises across corpora, not that it catches current campaigns.
- **URL features.** Adding eight richer host features (character runs, vowel ratio, label length, credential and brand
  keywords) to the same data and the same domain-level split moved ROC-AUC from 0.9672 to 0.9683. That is within noise,
  so the model was not changed: the limit is the training data, not the features.

## Candidate training pipeline

The dedicated `.github/workflows/ml-licensed-candidates.yml` builds URL and SMS candidates from UCI-only inputs,
records provenance, applies minimum ROC-AUC/FPR gates and uploads artifacts for review. Candidate status is not
production promotion.

The two JSON files in `ml/models/` are the currently shipped weight artifacts. Reviewed, redistributable training data now lives under `ml/datasets/raw/`; larger corpora are acquired into the ignored `ml/.datasets/` cache.

The new dataset work creates candidate artifacts and deliberately does not overwrite shipped weights. A successful training run is not proof of generalization. Keep candidate weights separate until source/time-held-out evaluation, threshold validation, model-card review and JavaScript/Python inference parity pass.

## Quick start

    python -m pip install numpy scikit-learn ucimlrepo
    python -m pip install "datasets[vision]" pillow

Train candidates from the committed datasets and approved acquisition scripts:

    python ml/datasets/train_candidates.py

Options:

    python ml/datasets/train_candidates.py --skip-email
    python ml/datasets/train_candidates.py --skip-image

The full workflow downloads a ~391 MB Zenodo email corpus and streams a bounded sample from the 1.79 TB Zitacron image dataset. Downloads and derived caches stay under `ml/.datasets/` (gitignored).

## Individual trainers

    python ml/datasets/prepare_uci.py --out-dir ml/.datasets/uci
    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt --out ml/models/url-host-v3-candidate.json

    python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv --out ml/models/message-v2-candidate.json
    python ml/train_email_model.py --data ml/.datasets/email/email_zenodo_sanitized.csv --out ml/models/email-v2-candidate.json
    python ml/train_pdf_model.py --data ml/datasets/raw/PDFMalware2022.csv --out ml/models/pdf-v2-candidate.json

    python ml/datasets/prepare_image_corpus.py --per-class 5000 --per-source-per-class 1000 --max-scan 500000
    python ml/train_image_model.py --cache ml/.datasets/image_forensics_zitacron.csv --out ml/models/image-v2-candidate.json

See [datasets/README.md](datasets/README.md) for data provenance, licensing, schemas, caveats and model promotion gates.

## Validation

The shared `training_validation.py` rejects empty or single-class train/validation/test splits. Email and image trainers use stratified group folds when sender/source IDs are available. URL training splits by registered domain. The SMS and PDF trainers still use seeded random splits after exact duplicate/filename cleanup; their current corpora do not provide sufficient campaign/source grouping metadata.

The parity fixture checks that JavaScript and Python inference agree for saved feature examples. It does not validate raw-file preprocessing parity, source/campaign leakage or detection quality on current threats.

Never present an advisory score as a calibrated probability or safety verdict.
