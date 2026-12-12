# Model promotion gate

Training scripts (`ml/train_*.py`, `ml/datasets/train_candidates.py`) write **candidates** to `ml/candidates/`. Nothing there is loaded at runtime and `*-candidate.json` files are git-ignored. `ml/promote.py` is the only supported path from a candidate to a production model.

## What the gate checks (`python ml/promote.py check|promote`)

Blocking: missing dataset provenance, split description or dataset SHA-256; no recognised open licence named for the training data, or a source described as unverified/undocumented; thresholds not ordered; missing held-out metrics; false-positive rate at the high threshold above 0.06; a regression against the production model (ROC AUC down more than 0.01, or recall at the high threshold down more than 0.02) unless `--allow-regression "<reason>"` is given; ROC AUC or precision at or above 0.995 unless a written leakage review is passed with `--ack-high-metric "<what was checked>"`; a name already in the registry. A named `--reviewer` and `--note` are required.

Warning only: a split description that does not mention de-duplication or group-disjointness.

What the gate **cannot** do: prove a dataset is leak-free, confirm a licence is correct, or replace review of the model card. It checks declared evidence and refuses what is missing or suspicious.

## Promotion and rollback

Without `--apply` the command reports and changes nothing. With `--apply` it copies the artifact to `ml/models/` and `web/src/lib/models/`, rewrites both `registry.json` files identically, moves the superseded artifact to `ml/models/archive/`, and appends an audit record to `ml/models/promotions.jsonl`. `python ml/promote.py rollback --task <task> --reviewer <name> --apply` restores the previous artifact after re-checking its recorded SHA-256. After promoting, regenerate the Python/JavaScript parity fixture (`scripts/generate_model_parity_fixture.py`), update `docs/MODEL_CARDS.md`, and run `tests/test_model_artifacts.py` and `tests/test_model_cross_platform.py`.

The registry states each model's status: `production`, `superseded` (archived, restorable), `removed` (deleted), `withdrawn` (never shipped for rights or validity reasons) or `rolled_back`.
