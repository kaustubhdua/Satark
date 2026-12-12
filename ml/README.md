# Models

Four learned models ship as plain JSON weight tables in `ml/models/` (copied byte-for-byte to
`web/src/lib/models/`). The browser and Python score identically; `tests/` checks parity to 1e-9. Scores are advisory
triage signals, never calibrated probabilities or safety verdicts.

| Model | Name | Training examples | Test ROC-AUC | Recall (high) | False-positive rate (high) |
|---|---|---:|---:|---:|---:|
| URL hostname | `satark-url-host-v3` | 160,000 | 0.9231 | 0.7001 | 0.0089 |
| Short message | `satark-message-v2` | 5,145 | 0.9776 | 0.9359 | 0.0046 |
| E-mail | `satark-email-v2` | 6,160 | 0.9715 | 0.8275 | 0.0206 |
| PDF structure | `satark-pdf-v2` | 7,419 | 0.9965 | 0.8874 | 0.0033 |

Held-out metrics come from each active model file's `metrics` block. Data sources and terms are in `NOTICE.md`.
The former `satark-url-host-v1/v2`, `satark-message-v1` and `satark-image-v1` artifacts were withdrawn, and the superseded `satark-email-v1` and `satark-pdf-v1` artifacts and the v1 PDF trainer were deleted. The
active URL v3 and message v2 weights were retrained from UCI-only CC BY 4.0 sources: PhiUSIIL hosts (80,000 per
class, registered-domain-disjoint split) and the privacy-minimized SMS Spam Collection (exact duplicates removed).
The old Tranco composite and short-email mirror are not used. Image review still uses local metadata, ELA and QR
signals but emits no learned authenticity score. The candidate workflow uploads review branches; promotion remains
a separate, tested code change. A future image model still requires approved redistributable data, at least five
distinct sources per class, an untouched external benchmark and browser/Python parity.

## Additional committed research data

`ml/datasets/raw/uci_phishing_websites_327.arff` adds the UCI Phishing Websites benchmark (11,055 rows; 30 page/URL indicators; CC BY 4.0; DOI 10.24432/C51W2X). It is not a hostname-only URL model training input. The manifest records its checksum, label counts, duplicate feature vectors and conflicting labels. See [dataset documentation](datasets/README.md).

## Retraining

Trainers take reviewed local data files and write a candidate artifact to `ml/candidates/`. A candidate never replaces a
production model by itself: `python ml/promote.py` checks provenance, licence, split and held-out metrics, compares against
the production model, and only then (with `--apply` and a named reviewer) updates `ml/models/`, `web/src/lib/models/` and the
registry, archiving the previous artifact for rollback. See [docs/MODEL_PROMOTION.md](../docs/MODEL_PROMOTION.md). Regenerate
the parity fixture (`scripts/generate_model_parity_fixture.py`) after a promotion.

```text
python ml/train_url_model.py --phish <hosts.txt> --benign <hosts.txt> [--per-class N] [--out PATH]
python ml/train_message_model.py --data <dataset>
python ml/train_email_model.py --data <dataset>
python ml/train_pdf_v2.py --csv <feature-csv>
python ml/train_image_model.py --cache <feature-csv>
```

The active URL v3 model uses only UCI PhiUSIIL (CC BY 4.0), hostname-only preprocessing and registered-domain-disjoint
splits. No popularity-list benchmark is claimed.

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

The four JSON files in `ml/models/` are the currently shipped weight artifacts. Reviewed, redistributable training data now lives under `ml/datasets/raw/`; larger corpora are acquired into the ignored `ml/.datasets/` cache.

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
    python ml/train_url_model.py --phish ml/.datasets/uci/phiusiil_phishing_hosts.txt --benign ml/.datasets/uci/phiusiil_benign_hosts.txt --out ml/candidates/url-host-candidate.json

    python ml/train_message_model.py --data ml/datasets/raw/uci_sms_spam_collection.tsv --out ml/candidates/message-candidate.json
    python ml/train_email_model.py --data ml/.datasets/email/email_zenodo_sanitized.csv --out ml/candidates/email-candidate.json
    python ml/train_pdf_v2.py --csv ml/datasets/raw/PDFMalware2022.csv --out ml/candidates/pdf-candidate.json

    python ml/datasets/prepare_image_corpus.py --per-class 5000 --per-source-per-class 1000 --max-scan 500000
    python ml/train_image_model.py --cache ml/.datasets/image_forensics_zitacron.csv --out ml/candidates/image-candidate.json

See [datasets/README.md](datasets/README.md) for data provenance, licensing, schemas, caveats and model promotion gates.

## Validation

The shared `training_validation.py` rejects empty or single-class train/validation/test splits. Email and image trainers use stratified group folds when sender/source IDs are available. URL training splits by registered domain. The SMS and PDF trainers still use seeded random splits after exact duplicate/filename cleanup; their current corpora do not provide sufficient campaign/source grouping metadata.

The parity fixture checks that JavaScript and Python inference agree for saved feature examples. It does not validate raw-file preprocessing parity, source/campaign leakage or detection quality on current threats.

Never present an advisory score as a calibrated probability or safety verdict.
