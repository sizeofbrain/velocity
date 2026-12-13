# Model Training & Evaluation Protocol

No pre-trained ML weights are shipped in `velocity-v1` because Velocity never fabricates training datasets or accuracy metrics. When maintainers curate a verified dataset, training and promotion must follow this protocol:

## 1. Feature Extraction

Use `velocity_core/ml_beta/feature_extractor.py` to generate deterministic numerical feature vectors from static archive and ASM bytecode metadata (class counts, obfuscation ratios, Mixin target counts, JNI/reflection/network indicator counts, entropy, and nested archive counts). Never include absolute file paths, usernames, or timestamps in feature vectors.

## 2. Family-Grouped Splitting (Anti-Leakage)

- Every sample must carry a `family` label.
- Splits (train / validation / holdout test) must be validated with `validate_family_grouped_split()` in `velocity_core/ml_beta/feedback.py` so no client family appears in both train and test sets.
- Duplicate SHA-256 hashes and conflicting human labels must be resolved before training.

## 3. Evaluation Gate (`.github/workflows/ml-evaluation.yml`)

A candidate model (e.g., LightGBM 4.7+ or scikit-learn 1.9+ gradient-boosted trees) may only be promoted to `evaluation_status: "validated"` if:

- Holdout false-positive rate on verified benign Modrinth/CurseForge mods is below the configured release threshold.
- Calibration (Brier score / ECE) and per-family recall are logged transparently in the release metadata.
- The resulting model artifact is hashed (SHA-256) and signed with the maintainer Ed25519 key.
