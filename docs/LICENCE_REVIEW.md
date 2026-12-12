# Licence review (2026-12-12)

Scope: direct and transitive Python packages installed from `requirements*.txt`, and the direct production dependencies of `web/`. Method: read each package's own metadata (`importlib.metadata`, `package.json`); no third-party scanner was installed. This is an engineering screen, not legal advice.

| Area | Result |
|---|---|
| Python (about 100 distributions) | Predominantly MIT, BSD, Apache-2.0 and PSF. |
| Needs attention | `psycopg` and `psycopg-binary` are LGPL-3.0-only. They are used unmodified as a dynamically linked dependency; do not vendor or modify them. One MPL-2.0 package (file-level copyleft, unmodified). |
| Web direct production deps (13) | MIT (6), Apache-2.0 (4), OFL-1.1 (3, bundled fonts). |
| Web transitive production deps (90 packages, read from installed `package.json`) | MIT 61, Apache-2.0 11, MPL-2.0 3, OFL-1.1 3, ISC 2, 0BSD 2, BlueOak 2, BSD 2, CC-BY-4.0 1. Three LGPL-3.0 entries are `sharp` image-library binaries (`@img/sharp-libvips-*`, `@img/sharp-wasm32`), pulled in by Next.js image handling and used unmodified as separate binaries. |
| Copyleft in shipped code | No GPL or AGPL anywhere. LGPL only in unmodified dependencies (psycopg, sharp-libvips). |
| Model and dataset terms | Four active model artifacts are attributed in `NOTICE.md` and `docs/MODEL_CARDS.md`: UCI PhiUSIIL URL hosts and UCI SMS (both CC BY 4.0), Apache/MIT email corpora, and CIC-Evasive-PDFMal2022 feature data. Exact UCI source/version and derived-host checksums are recorded in `ml/datasets/provenance/`; the source catalogue is `ml/datasets/catalog.json`. The former Tranco URL composite, short-email mirror and undocumented image source are withdrawn. The owner should confirm all terms before commercial redistribution. |
| Wazuh | No Wazuh source, rules, package, service or runtime dependency is shipped. A narrow parser allowlist remains only for historical imported source-severity records. |

Open items for the owner: confirm the project's own licence choice against the LGPL and MPL dependencies. Dev-only npm dependencies were not reviewed because they are not shipped.

## npm lockfile record (all declared packages, including development-only and per-platform binaries)

Counted from `web/package-lock.json` license fields (no network, no scanner), 154 entries, none without a licence field:

| Group | Count | Licences |
|---|---:|---|
| Development-only (`dev: true`) | 10 | MIT 6, Apache-2.0 3, MPL-2.0 1 (`axe-core`, test-time accessibility checker, not shipped) |
| Runtime and build | 144 | MIT 85, Apache-2.0 21, MPL-2.0 12, LGPL-3.0-or-later 10, OFL-1.1 3, Apache-2.0 AND LGPL-3.0-or-later 3, 0BSD 2, BlueOak-1.0.0 2, ISC 2, Apache-2.0 AND LGPL-3.0-or-later AND MIT 1, CC-BY-4.0 1, BSD-3-Clause 1, BSD-2-Clause 1 |

The lockfile lists the platform-specific optional binaries for every platform; an install fetches only the host's variant. The LGPL entries are all `@img/sharp-*` prebuilt libvips binaries and the MPL entries are `lightningcss-*` platform binaries (plus `axe-core` in development). Both are used unmodified as separate packages. Redistributing a bundled build that includes the sharp libvips binary carries LGPL notice obligations; that is a distribution decision for the owner and is not resolved here. This is a metadata count from the lockfile, not a legal opinion.
