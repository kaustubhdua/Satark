# Notices

SATARK application source code is licensed under the GNU Affero General Public License v3.0 only (see `LICENSE`).
`web/package.json` declares the same `AGPL-3.0-only` identifier. There is no separate MIT licence grant for SATARK
in this repository. References to MIT below apply only to identified third-party datasets or dependencies; they do not
change the licence of SATARK code. If you run a modified version as a network service, AGPL-3.0 section 13 applies.

Dataset licences are independent of the application licence. A dataset's licence does not automatically grant rights
to the source code, and the AGPL notice does not relicense third-party data.

## Data used to train the shipped models

Derived weight tables are shipped in `ml/models/` and `web/src/lib/models/`. The branch commits a privacy-minimized
UCI SMS derivative (CC BY 4.0) and the feature-only CIC-Evasive-PDFMal2022 table under `ml/datasets/raw/`. The
PhiUSIIL URL source is fetched from UCI and its exact source/version, label mapping and derived-host checksums are
recorded in `ml/datasets/provenance/uci-licensed-candidates-2026-12-12.json`. Each source is separately attributed
below and in `ml/datasets/raw/README.md`. Other candidate corpora are acquired into ignored local caches and are not
redistributed by this repository.

| Model | Source | Terms |
|---|---|---|
| satark-url-host-v3 | UCI PhiUSIIL Phishing URL (Website), dataset ID 967; locally reduced to hostnames | CC BY 4.0; attribute Prasad and Chandra (2024), DOI 10.1016/j.cose.2023.103545 |
| satark-message-v2 | UCI SMS Spam Collection, dataset ID 228; privacy-minimized derivative | CC BY 4.0; attribute Almeida and Hidalgo (2011), DOI 10.24432/C5CC84 |
| satark-email-v2 | Apache SpamAssassin + Dizzzy0x00/LLMGen-Phishing-Email-Dataset + darkknight25/phishing_benign_email_dataset | Apache-2.0 + Apache-2.0 + MIT |
| satark-pdf-v2 | CIC-Evasive-PDFMal2022 (UNB Canadian Institute for Cybersecurity) | CIC permits redistribution with dataset and paper citation; see `ml/datasets/raw/README.md` |

## Withdrawn model artifacts

- `satark-url-host-v1` was removed because its benign source `zer0h/top-1000000-domains` had no documented licence.
- `satark-url-host-v2` was removed pending rights review because its Tranco composite input includes provider data with CC BY-NC 4.0 and CC BY-SA 4.0 terms; the exact Tranco list ID was not recorded in the model metadata.
- `satark-image-v1` was removed because the 300-image source had no documented dataset card or verified licence.
- `satark-message-v1` was removed because the exact provenance/licence of the short-email mirror used alongside UCI SMS was not established; a related dataset card's LGPL-3.0 metadata does not establish the mirror's original Kaggle rights.

No learned image weights are currently shipped. URL-hostname, short-message, email and PDF learned scoring are active as advisory signals; deterministic URL checks and local image metadata/ELA/QR analysis remain available.

Where terms are mixed or an upstream mirror does not establish the original rights, do not rely on the affected model commercially without a separate review. The previous short-message mirror and Tranco-based URL weights remain withdrawn; their replacements use only UCI CC BY 4.0 datasets. The expanded candidate registry is not blanket approval for every listed source. See
`docs/MODEL_CARDS.md` and `ml/datasets/catalog.json`.


## Additional datasets mirrored for candidate retraining

The following data files are included for reproducible training. The UCI SMS derivative and CIC PDF table are sources for active model weights above; adding other candidate datasets does not promote a candidate model into production.

| Dataset file | Source and attribution | Terms and modifications |
|---|---|---|
| `ml/datasets/raw/uci_sms_spam_collection.tsv` | Almeida, T. A. and Hidalgo, J. M., *SMS Spam Collection*, UCI Machine Learning Repository, DOI: 10.24432/C5CC84. [Official dataset page](https://archive.ics.uci.edu/dataset/228/sms+spam+collection). | CC BY 4.0. The committed derivative redacts phone-like identifiers, email addresses and live URLs; the original labels and message text are retained where not redacted. Attribute the original authors and identify these modifications when redistributing. |
| `ml/datasets/raw/PDFMalware2022.csv` | Issakhani, M., Victor, P., Tekeoglu, A. and Lashkari, A. H., *PDF Malware Detection Based on Stacking Learning*, ICISSP 2022. [Official CIC dataset page](https://www.unb.ca/cic/datasets/pdfmal-2022.html). | The CIC page permits redistribution with citation. The committed file contains derived feature rows only, not PDF or malware binaries. One malformed row with an unlabeled `NaN` class was excluded; 10,025 labelled rows remain (5,557 malicious / 4,468 benign). |

The dataset catalogue and `ml/datasets/raw/README.md` record source URLs, label semantics, acquisition notes and additional caveats. Candidate training is opt-in and writes candidate artifacts; it does not overwrite production model files.

## Security reference data

The curated `data/firstlight/attack-techniques.json` snapshot contains nine selected MITRE ATT&CK® Enterprise v20.1 technique references used by FIRSTLIGHT rule metadata. Source: [MITRE ATT&CK STIX data, v20.1](https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1). The short explanatory summaries are SATARK-authored; the file is not the complete ATT&CK knowledge base or a live intelligence feed.

MITRE's [Terms of Use](https://attack.mitre.org/resources/terms-of-use/) grant a non-exclusive, royalty-free licence for research, development and commercial purposes, provided the copyright designation and licence are reproduced with copies. Required notice:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Its inclusion does not imply MITRE endorsement or support for SATARK. ATT&CK mappings are investigative context, not proof of compromise or guaranteed defensive coverage.

## Third-party software

Runtime dependencies keep their own licences (React, Next.js, jsQR, pdf.js, Fontsource fonts (Press Start 2P, VT323, Pixelify Sans; SIL OFL), FastAPI,
SQLAlchemy and others), all permissive or compatible with AGPL-3.0. The report PDF bundle includes pdfmake under
MIT and the Roboto font under SIL OFL 1.1; the Roboto notice and full font licence are in
`web/public/licenses/OFL-Roboto.txt`. SATARK's icons are drawn in-house
(`web/src/components/icons.tsx`).

The Android app bundles Press Start 2P and VT323 (TTF, SIL OFL 1.1) in `android/app/src/main/res/font/`; the font authors are credited in the font files.

PDF OCR uses Tesseract.js and its WebAssembly core (Apache-2.0) with English trained data from
`tesseract-ocr/tessdata_fast` (Apache-2.0). OCR is an optional, browser-local aid; the recognition can be wrong and
must be checked against the source PDF. The pinned runtime and model assets are copied from package dependencies to
same-origin static paths at build time; neither the source PDF nor page images are sent to an OCR provider.
