# Velocity ML Beta Models Directory

No production trained model weights are bundled in `velocity-v1`.

Any future model artifact placed here must include a signed manifest with:
- `model_version`
- `feature_schema_version`
- `training_dataset_version`
- `evaluation_status: "validated"`
- `sha256` matching the artifact file

Unvalidated or tampered artifacts are rejected automatically by `velocity_core/ml_beta/runtime.py`.
