# Notices

SATARK application source code is licensed under the GNU Affero General Public License v3.0 only (see `LICENSE`).
`web/package.json` declares the same `AGPL-3.0-only` identifier. There is no separate MIT licence grant for SATARK
in this repository. References to MIT below apply only to identified third-party datasets or dependencies; they do not
change the licence of SATARK code. If you run a modified version as a network service, AGPL-3.0 section 13 applies.

Dataset licences are independent of the application licence. A dataset's licence does not automatically grant rights
to the source code, and the AGPL notice does not relicense third-party data.

## Data used to train the shipped models

Derived weight tables are shipped in `ml/models/` and `web/src/lib/models/`. The research branch also commits two
source datasets under `ml/datasets/raw/`: a privacy-minimized UCI SMS derivative (CC BY 4.0) and the feature-only
CIC-Evasive-PDFMal2022 table (redistribution permitted by CIC when the dataset and paper are cited). These datasets
are separately attributed in `ml/datasets/raw/README.md`. Other candidate corpora are acquired into ignored local
caches and are not redistributed by this repository.

| Model | Source | Terms |
|---|---|---|
| satark-url-host-v2 | UCI PhiUSIIL ID 967 (phishing) + Tranco top-1M & UCI PhiUSIIL (benign) | CC BY 4.0 (UCI PhiUSIIL) + open academic research list (Tranco) |
| satark-url-host-v1 (superseded) | `mitchellkrogza/Phishing.Database` + `zer0h/top-1000000-domains` | MIT (phishing) + unstated repo licence (benign) |
| satark-message-v1 | Historical SMS Spam Collection v.1 (UCI) plus a third-party phishing-email corpus | UCI derivative: CC BY 4.0; the additional historical corpus has separate provenance and terms to verify |
| satark-email-v2 | Apache SpamAssassin Public Corpus + `Dizzzy0x00/LLMGen-Phishing-Email-Dataset` + `darkknight25/phishing_benign_email_dataset` | Apache-2.0 + MIT |
| satark-email-v1 (superseded) | CEAS 2008 Live Spam Challenge corpus via `PHP4Life/Phishing-Email-Dataset` | redistribution terms not stated |
| satark-pdf-v2 | CIC-Evasive-PDFMal2022 (UNB Canadian Institute for Cybersecurity, deduplicated) | CIC permits redistribution with dataset and paper citation; see `ml/datasets/raw/README.md` |
| satark-pdf-v1 (superseded) | CIC-Evasive-PDFMal2022 (UNB Canadian Institute for Cybersecurity) | CIC permits redistribution with dataset and paper citation; see `ml/datasets/raw/README.md` |
| satark-image-v1 | `Hemg/AI-vs-Real-images` (Hugging Face), 300-image subset | see the dataset card |
| Android File Guard | EMBER2024 (Elastic) subset | see the EMBER2024 repository licence |

Where terms are unstated or mixed, treat the affected model as research-grade and do not rely on it commercially
without checking the original data licence. In particular, the legacy URL model includes a source whose repository
has no stated licence, the legacy email corpus has unstated redistribution terms, and the image model's 300-image
source has no verified licence. The expanded candidate registry is not blanket approval for every listed source. See
`docs/MODEL_CARDS.md` and `ml/datasets/catalog.json`.


## Additional datasets mirrored for candidate retraining

The following data files are included for reproducible candidate training. They are **not** the source-data record for the already-shipped model weights above, and adding them does not promote any candidate model into production.

| Dataset file | Source and attribution | Terms and modifications |
|---|---|---|
| `ml/datasets/raw/uci_sms_spam_collection.tsv` | Almeida, T. A. and Hidalgo, J. M., *SMS Spam Collection*, UCI Machine Learning Repository, DOI: 10.24432/C5CC84. [Official dataset page](https://archive.ics.uci.edu/dataset/228/sms+spam+collection). | CC BY 4.0. The committed derivative redacts phone-like identifiers, email addresses and live URLs; the original labels and message text are retained where not redacted. Attribute the original authors and identify these modifications when redistributing. |
| `ml/datasets/raw/PDFMalware2022.csv` | Issakhani, M., Victor, P., Tekeoglu, A. and Lashkari, A. H., *PDF Malware Detection Based on Stacking Learning*, ICISSP 2022. [Official CIC dataset page](https://www.unb.ca/cic/datasets/pdfmal-2022.html). | The CIC page permits redistribution with citation. The committed file contains derived feature rows only, not PDF or malware binaries. One malformed row with an unlabeled `NaN` class was excluded; 10,025 labelled rows remain (5,557 malicious / 4,468 benign). |

The dataset catalogue and `ml/datasets/raw/README.md` record source URLs, label semantics, acquisition notes and additional caveats. Candidate training is opt-in and writes candidate artifacts; it does not overwrite production model files.

## Third-party software

Runtime dependencies keep their own licences (React, Next.js, jsQR, pdf.js, Geist, Fontsource fonts, FastAPI,
SQLAlchemy and others), all permissive or compatible with AGPL-3.0. The report PDF bundle includes pdfmake under
MIT and the Roboto font under SIL OFL 1.1; the Roboto notice and full font licence are in
`web/public/licenses/OFL-Roboto.txt`. SATARK's icons are drawn in-house
(`web/src/components/icons.tsx`).

PDF OCR uses Tesseract.js and its WebAssembly core (Apache-2.0) with English trained data from
`tesseract-ocr/tessdata_fast` (Apache-2.0). OCR is an optional, browser-local aid; the recognition can be wrong and
must be checked against the source PDF. The pinned runtime and model assets are copied from package dependencies to
same-origin static paths at build time; neither the source PDF nor page images are sent to an OCR provider.
