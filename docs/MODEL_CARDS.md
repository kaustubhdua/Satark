# SATARK model cards

SATARK ships five local learned models next to its deterministic rules. All models are **advisory**: they add a labelled
signal to an analysis, they never produce a verdict, and the rules and the analyst's judgment stay authoritative.
All five run entirely locally (in the browser or the web server's analysis route; no third-party API) as plain JSON weight tables.

The Python training scripts and shipped JSON weight tables are versioned. This repository now includes a privacy-minimized UCI SMS dataset and a feature-only CIC PDF dataset under `ml/datasets/raw/`; larger email, URL and image corpora are acquired into an ignored local cache. The existing shipped weights have not been replaced by the new candidate pipelines. Source hashes identify bytes used for each candidate, but not every historical input used to build the currently shipped artifacts is retained.
The parity fixture checks Python/JavaScript inference parity for saved examples; it does not validate dataset rights,
preprocessing parity on raw files, or real-world detection performance.

## satark-url-host-v1 — hostname lexical risk

| | |
|---|---|
| Task | Does the **hostname text** of a URL resemble hosts seen in phishing lists? |
| Positives | 430,045 unique hosts from `mitchellkrogza/Phishing.Database` `phishing-links-ACTIVE.txt` (120,000 sampled) |
| Negatives | popularity-ranked domains from `zer0h/top-1000000-domains` (120,000 sampled) |
| Features | binary char 3–5-grams of the host plus structural tokens (length, label count, digit share, hyphens, TLD, IP) |
| Model | L2 logistic regression, 20,000 weighted tokens (346 KB) |
| Split | by registered domain, 80/10/10 (train / threshold / test) — no domain appears on both sides |
| Held-out result | ROC-AUC **0.949**; at the "high" threshold: recall **78.4 %**, false-positive rate **0.86 %** |
| Popular sites | 26 of 7,443 unseen top-10k domains (0.35 %) scored "high" |

## satark-message-v1 — short message & smishing wording

| | |
|---|---|
| Task | Does the **wording** of a short message (<300 chars) resemble spam, smishing, or phishing? |
| Data | SMS Spam Collection v.1 (UCI) + short messages (<400 chars) from `sahith002/phishing-email-dataset` `Phishing_Email.csv` |
| Features | binary word uni/bi-grams plus tokens for URL, long number, money, shouting, length |
| Model | L2 logistic regression, 6,000 weighted tokens (124 KB), class-balanced |
| Split | random 80/10/10 after exact-duplicate removal |
| Held-out result | ROC-AUC **0.994**; at "high": recall **81.7 %**, precision **99.5 %**, false-positive rate **0.15 %** (test set: 910 messages, 224 positive) |

## satark-email-v1 — email-length wording

| | |
|---|---|
| Task | Does the **wording** of a longer message (300+ characters; first 3,000 characters) resemble phishing or spam email? |
| Data | `sahith002/phishing-email-dataset` `Phishing_Email.csv` (17,105 unique multi-corpus emails) |
| Features / model | same binary word uni/bi-gram tokens as the message model; L2 logistic regression, 8,000 weighted tokens (168 KB), class-balanced |
| Split | For the shipped modern source: 80/10/10 by adjacent five-row blocks after prefix deduplication. This does not isolate source, sender, campaign or image-level provenance. |
| Held-out result | ROC-AUC **0.998**; at "high": recall **97.1 %**, precision **98.4 %**, false-positive rate **0.94 %** (test: 1,694 emails, 628 phishing) |

## satark-pdf-v2 — PDF structural risk (production)

| | |
|---|---|
| Task | Does the **internal object/action structure** of a PDF resemble evasive or malicious PDFs? |
| Data | CIC-Evasive-PDFMal2022 (`PDFMalware2022.csv`): `10,025` raw rows audited down to **`7,419` unique 21-feature vectors** after removing `2,602` duplicate vectors and `4` conflicting-label vectors. |
| Features | 21 static structural counts/flags (`/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/AcroForm`, `/XFA`, `/RichMedia`, `/JBIG2Decode`, `/ObjStm`, `/Encrypt`, size, pages, `obj`/`endobj`, `stream`/`endstream`, `xref`, `trailer`, `startxref`) |
| Model | Gradient Boosted Decision Trees (`80` trees, `max_depth=4`, `learning_rate=0.08`, 54 KB pure JSON) |
| Split | Deduplicated stratified 70/15/15 (`train=5,193`, `val=1,113`, `test=1,113`, matching the artifact metadata) |
| Held-out result | ROC-AUC **0.9965**, PR-AUC **0.9960**, Brier **0.019**; at "high" (`2.02529`): precision **99.56 %**, recall **88.74 %**, F1 **93.84 %**, false-positive rate **0.33 %** (`2 / 598` benign). Outperformed Logistic Regression (ROC-AUC `0.9336`, FPR `7.36 %`) on the same deduplicated split. |

**Leakage and validity caveats.** The earlier v1 figures were inflated because the raw CSV contains thousands of identical feature vectors that landed on both sides of a random split. v2 removes exact duplicate and label-conflicting vectors before splitting, so no identical vector appears in more than one split. Two limits remain: near-duplicate vectors from the same malware family can still be correlated across splits, and the whole dataset comes from one source (a laboratory corpus, not files seen in the wild). Treat the numbers above as an optimistic upper bound for a single-source structural classifier, not as expected field accuracy. An independent, differently sourced evaluation set has not been run.

## satark-pdf-v1 — PDF structural risk (superseded by satark-pdf-v2)

| | |
|---|---|
| Task | Does the **internal object/action structure** of a PDF resemble malicious PDFs? |
| Data | CIC-Evasive-PDFMal2022 (`arcofiero/PDF_Malware_Detection` `PDFMalware2022.csv`) — 10,025 PDFs (5,557 malicious, 4,468 benign) |
| Features | binary structural tokens (`/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/AcroForm`, `/XFA`, `/RichMedia`, `/JBIG2Decode`, `/ObjStm`, `/Encrypt`, bucketed size, pages, obj/stream counts and mismatches) |
| Model | L2 logistic regression, 41 weighted tokens (1.7 KB), class-balanced |
| Split | random 80/10/10 after filename deduplication; file variants and source/campaign leakage are not controlled |
| Held-out result | ROC-AUC **0.995**; at "high": recall **95.7 %**, precision **97.5 %**, false-positive rate **3.33 %** (test: 1,003 PDFs, 582 malicious) |

## satark-image-v1 — experimental image-feature advisory

| | |
|---|---|
| Task | Do **Error Level Analysis (ELA)**, high-frequency noise, flatness, and dimension tokens distinguish samples labeled Fake from samples labeled Real in this source? |
| Data | 300-row balanced subset of `Hemg/AI-vs-Real-images` (Hugging Face); its dataset page has no dataset card or declared license, so reuse rights and source-image provenance are unverified. Do not describe this as a verified open-source dataset. |
| Features | 128×128 JPEG q=90 ELA mean/std/high-ratio, 3×3 Laplacian edge/noise mean/std, adjacent-pixel flatness ratio, HSV saturation mean, power-of-2 / square / resolution tokens |
| Model | L2 logistic regression, 31 weighted tokens (1.5 KB), class-balanced |
| Split | random 80/10/10; no image-hash, near-duplicate, generator, or source holdout |
| Held-out result | ROC-AUC **0.866** on only 30 test images; at "high": recall **45.5 %**, precision **83.3 %**, false-positive rate **5.26 %**. These results do not establish general AI-image, manipulation, or deepfake detection. |

## Dataset expansion / candidate retraining status

A rights-aware 31-source dataset registry (`ml/datasets/catalog.json`), committed SMS and PDF training data, verified Zenodo email acquisition, UCI PhiUSIIL URL preparation (`ml/datasets/prepare_uci.py`, supporting both `ucimlrepo` and `--phiusiil-csv`), and a streaming source-aware image preparation/training pipeline are in place. Candidate model artifacts are written separately and are not production weights. The old `satark-image-v1` remains the shipped experimental model with its original unverified dataset provenance until a candidate passes independent external evaluation and browser parity tests.

### Independent evaluation (`ml/evaluate_models.py`, 2026-12-06)

Command: `python ml/evaluate_models.py` (evaluated at each model's `high` threshold on deterministic held-out splits):

| Model / Artifact | Dataset & Split | Samples (Pos / Neg) | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | Brier | Median Latency |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ml/models/message-v1.json` | UCI SMS (`uci_sms_spam_collection.tsv`, 10% holdout) | 515 (78 / 437) | 0.9825 | 1.0000 | 0.8846 | 0.9388 | 0.9999 | 0.9997 | 0.0000 | 0.0050 | 0.064 ms |
| `message-v2-candidate.json` (SMS-only) | UCI SMS (10% holdout) | 515 (78 / 437) | 0.9864 | 0.9733 | 0.9359 | 0.9542 | 0.9776 | 0.9645 | 0.0046 | 0.0131 | 0.064 ms |
| `ml/models/pdf-v1.json` (superseded) | CIC-Evasive-PDFMal2022 (10% holdout) | 1,003 (582 / 421) | 0.9511 | 0.9854 | 0.9296 | 0.9567 | 0.9941 | 0.9961 | 0.0190 | 0.0284 | 0.004 ms |
| `ml/models/pdf-v2.json` (**production GBDT**) | CIC-Evasive-PDFMal2022 deduplicated (70/15/15) | 1,113 (515 / 598) | 0.9461 | 0.9956 | 0.8874 | 0.9384 | 0.9965 | 0.9960 | 0.0033 | 0.0190 | <0.05 ms |
| `ml/models/email-v2.json` (**production**) | Apache SpamAssassin + LLMGen (Apache-2.0) + darkknight25 (MIT), sender-disjoint | 1,256 (626 / 630) | — | 0.9755 | 0.8275 | 0.8954 | 0.9715 | — | 0.0206 | — | <0.1 ms |
| `ml/models/email-v1.json` (superseded) | Apache SpamAssassin Public Corpus (`easy_ham`, `hard_ham`, `spam_2`) | 4,046 (1,326 / 2,720) | — | 0.9815 | 0.9578 | 0.9695 | 0.9979 | 0.9956 | 0.0088 | — | <0.1 ms |
| `ml/models/url-host-v2.json` (**production**) | UCI PhiUSIIL (CC BY 4.0) + Tranco top-1M (ranked benign) | 18,817 (5,381 / 13,436) | 0.8366 | 0.9480 | 0.4536 | 0.6136 | 0.8880 | 0.8208 | 0.0100 | 0.1093 | 0.026 ms |
| `ml/models/url-host-v1.json` (superseded) | UCI PhiUSIIL (CC BY 4.0, reg-domain-disjoint 10%) | 18,817 (5,381 / 13,436) | 0.8180 | 0.8724 | 0.4258 | 0.5722 | 0.7758 | 0.6942 | 0.0249 | 0.1620 | 0.070 ms |
| `url-host-v2-candidate.json` (**rejected**) | UCI PhiUSIIL (CC BY 4.0, reg-domain-disjoint 10%) | 18,817 (5,381 / 13,436) | 0.8512 | 0.9785 | 0.4904 | 0.6534 | 0.9181 | 0.8698 | 0.0043 | 0.0912 | 0.055 ms |

> [!NOTE]
> - **`url-host-v2-candidate.json` rejected for production:** Despite higher PhiUSIIL holdout AUC, it flagged `github.com` (`0.8435`), `google.com` (`0.5569`), and `microsoft.com` (`0.3583`) as `elevated` because its benign set lacked popularity weighting. `satark-url-host-v1` remains in production.
> - **`Zitacron/real-vs-ai-corpus` source-disjoint image benchmark (240 images, 4 CC BY 4.0 / Apache-2.0 / MIT sources):** Discrete-bucket Logistic Regression achieved ROC-AUC `0.9869`, PR-AUC `0.9821`, F1 `0.9677`, FPR `0.0667` across unseen sources, whereas continuous `RandomForest` (`0.5388`) and `GBT` (`0.4000`) overfit to source resolution/compression distributions. `satark-image-v1` stays `experimental` until >= 5 sources per class are collected.

## Notes & remaining rule-based workflows

- **QR review**: decodes QR payloads in-browser via `BarcodeDetector` / `jsQR` and scores extracted URLs using `satark-url-host-v1` + URL rules.
- **Image review**: runs `satark-image-v1` + 10x ELA residual map + `jsQR` embedded QR scan in-browser.
- **Video/media review**: samples up to 6 frames in-browser and computes measured browser-side image features; reusing the image model on video frames is experimental, has no video-specific evaluation, and does not analyze audio or issue deepfake verdicts.
- **FIRSTLIGHT investigation**: 10 deterministic, explainable rules so analysts can audit every finding.

Retraining and any claim of improvement must keep the held-out split, record dataset hashes in the model JSON, and update this file.
