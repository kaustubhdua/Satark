# Dataset attribution and handling

## UCI SMS Spam Collection

The committed file `uci_sms_spam_collection.tsv` is a privacy-minimized derivative of the UCI SMS Spam Collection (Almeida & Hidalgo, 2011).

- Official record: https://archive.ics.uci.edu/dataset/228/sms+spam+collection
- DOI: https://doi.org/10.24432/C5CC84
- Licence: Creative Commons Attribution 4.0 International (CC BY 4.0)
- Upstream mirror used to obtain the source TSV: https://github.com/justmarkham/pycon-2016-tutorial/blob/master/data/sms.tsv
- Original size: 5,574 messages (4,827 ham, 747 spam).
- Label convention: `ham` = legitimate; `spam` = spam / potentially deceptive message.

### Privacy minimization applied to this committed copy

- Phone-number-like strings were replaced with `[PHONE_REDACTED]`.
- Email addresses were replaced with `redacted@example.invalid`.
- URLs were replaced with `https://redacted.invalid` so the trainer retains the presence-of-link signal without retaining active links.
- Labels and message text otherwise remain as supplied.

The resulting file contains 5,574 rows. Redaction counts during preparation: 447 phone-like strings, 7 email addresses and 108 URLs. These counts describe regex matches, not unique people or unique values.

### Citation

Almeida, T. & Hidalgo, J. (2011). SMS Spam Collection [Dataset]. UCI Machine Learning Repository. https://doi.org/10.24432/C5CC84.

Please retain this attribution when using or redistributing the dataset or derived materials.


## CIC-Evasive-PDFMal2022

The committed \`PDFMalware2022.csv\` is the feature-only table from the CIC-Evasive-PDFMal2022 dataset, mirrored from a public GitHub copy of the CIC dataset. The official CIC page explicitly permits redistribution, republication and mirroring provided the dataset and paper are cited.

- Official source: https://www.unb.ca/cic/datasets/pdfmal-2022.html
- Citation: Maryam Issakhani, Princy Victor, Ali Tekeoglu, and Arash Habibi Lashkari, “PDF Malware Detection Based on Stacking Learning,” ICISSP, February 2022.
- Committed CSV: 10,025 data rows, 5,557 Malicious and 4,468 Benign, with 10,025 unique filename hashes.
- The public mirror contained one malformed row whose `Class` value was `NaN`; it was excluded because it is not a labelled sample. The resulting 10,025 labelled rows match the official record count.
- Only extracted feature values are included. No PDF binaries or malware samples are committed.


## UCI Phishing Websites (#327)

The committed `uci_phishing_websites_327.arff` is the UCI feature table, containing 11,055 rows and 30 categorical features plus the `Result` label.

- Official source: https://archive.ics.uci.edu/dataset/327/phishing+websites
- DOI: https://doi.org/10.24432/C51W2X
- Authors: Rami Mohammad and Lee McCluskey.
- Licence: Creative Commons Attribution 4.0 International (CC BY 4.0).
- Label mapping: `-1` = phishing; `1` = legitimate.
- File format: ARFF feature table; no raw URLs, page contents, binaries or active indicators are included.
- Source copy: the original ARFF file was retrieved from a public mirror at https://github.com/andrew-chung-au/phishing-website-detection/blob/main/data/training-dataset.arff and cross-checked against the UCI record's published schema and 11,055-row count.
- The feature table contains 5,270 duplicate rows and 64 feature patterns with conflicting labels. The manifest groups identical feature vectors into the same deterministic split and records label conflicts; do not treat its row-level metrics as independent real-world accuracy.

This is a historical page-feature benchmark, not input for SATARK's current hostname-only URL model. It is committed for reproducible research and future feature-based model evaluation, not automatic model promotion.

Citation: Mohammad, R. & McCluskey, L. (2012). Phishing Websites [Dataset]. UCI Machine Learning Repository. https://doi.org/10.24432/C51W2X.
