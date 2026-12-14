# SATARK training datasets

This branch holds third-party datasets used to train SATARK models, kept apart from the code so normal clones stay small.

## PhiUSIIL_Phishing_URL_Dataset.csv

- Source: UCI Machine Learning Repository, dataset 967, "PhiUSIIL Phishing URL (Website)"
  https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- Authors: Arvind Prasad and Shalini Chandra. Paper: "PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning", Computers & Security 136 (2024) 103545, https://doi.org/10.1016/j.cose.2023.103545
- Licence: Creative Commons Attribution 4.0 International (CC BY 4.0). Redistributed unmodified.
- SHA-256: a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6
- Used by: ml/train_url_model.py (satark-url-host models); see NOTICE.md and docs/MODEL_CARDS.md on main.

Other datasets the models were trained on are either already in ml/datasets on main or are listed with their source and SHA-256 in each model's training record, to be downloaded from their publishers.
