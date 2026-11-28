# Notices

SATARK is licensed under the GNU Affero General Public License v3.0 only (see `LICENSE`). If you run a modified
version as a network service, the AGPL requires you to offer its source to that service's users.

## Data used to train the shipped models

Only derived weight tables are shipped (`ml/models/`, `web/src/lib/models/`); the source data is not redistributed.

| Model | Source | Terms |
|---|---|---|
| satark-url-host-v1 | `mitchellkrogza/Phishing.Database` (phishing URLs) | MIT |
| satark-url-host-v1 | `zer0h/top-1000000-domains` (popularity-ranked domains) | no licence stated in the repository |
| satark-message-v1 | SMS Spam Collection v.1, Almeida & Hidalgo (UCI), via `justmarkham/pycon-2016-tutorial` | research use; cite the authors |
| satark-email-v1 | CEAS 2008 Live Spam Challenge corpus via `PHP4Life/Phishing-Email-Dataset` | redistribution terms not stated |
| satark-pdf-v1 | CIC-Evasive-PDFMal2022 (UNB Canadian Institute for Cybersecurity), via `arcofiero/PDF_Malware_Detection` | research use; cite the authors |
| satark-image-v1 | `Hemg/AI-vs-Real-images` (Hugging Face), 300-image subset | see the dataset card |
| Android File Guard | EMBER2024 (Elastic) subset | see the EMBER2024 repository licence |

Where terms are unstated, treat the model as research-grade and do not rely on it commercially without checking the
original data licence. See `docs/MODEL_CARDS.md`.

## Third-party software

Runtime dependencies keep their own licences (React, Next.js, jsQR, pdf.js, Geist, Fontsource fonts, FastAPI,
SQLAlchemy and others), all permissive or compatible with AGPL-3.0. SATARK's icons are drawn in-house
(`web/src/components/icons.tsx`).
