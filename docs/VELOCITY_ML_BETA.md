# Velocity ML Beta (Optional Experimental Subsystem)

Velocity ML Beta is an **optional, experimental, offline-capable** secondary scoring subsystem under `velocity_core/ml_beta/`.

## Mandatory Safety & Governance Rules

1. **Disabled by default**: `VelocityMLConfig.enabled` defaults to `False`. When disabled, `MLBetaRuntime` never initializes, loads model files, performs inference, or emits predictions.
2. **Strict separation from deterministic findings**: ML outputs are recorded exclusively under `report.ml_predictions` with explicit `advisory_only: true` semantics and never override or suppress deterministic fingerprint matches.
3. **Artifact verification gate**: Before loading any local model artifact, `MLBetaRuntime` verifies:
   - Schema and metadata fields (`model_version`, `feature_schema_version`, `training_dataset_version`, `evaluation_status == "validated"`).
   - Exact SHA-256 checksum matching the signed manifest.
   - Unvalidated, expired, or tampered artifacts are rejected with `ScanStatus.FAILED`.
4. **No silent self-training**: Local feedback (`velocity_core/ml_beta/feedback.py`) is stored strictly as pending human-reviewed records. The runtime never retrains or trusts its own predictions automatically.

## Current Status

- Feature extraction (`feature_extractor.py`), runtime validation/gating (`runtime.py`), and feedback/leakage controls (`feedback.py`) are **implemented and unit-tested**.
- **No production trained model weights are bundled** in this repository. Training a real model requires an audited, legally redistributable dataset and external ML dependencies (LightGBM 4.7+ / scikit-learn 1.9+) via `.github/workflows/ml-evaluation.yml`.
