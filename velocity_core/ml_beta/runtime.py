from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import VelocityMLConfig
from ..status import Diagnostic, ScanStatus
from .feature_extractor import FEATURE_EXTRACTOR_VERSION


@dataclass
class MLInferenceResult:
    status: ScanStatus
    profile: str
    model_id: Optional[str] = None
    model_version: Optional[str] = None
    feature_extractor_version: str = FEATURE_EXTRACTOR_VERSION
    training_dataset_revision: Optional[str] = None
    training_date: Optional[str] = None
    model_checksum: Optional[str] = None
    prediction: Optional[str] = None
    calibrated_confidence: Optional[float] = None
    out_of_distribution: bool = False
    known_limitations: List[str] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "profile": self.profile,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "feature_extractor_version": self.feature_extractor_version,
            "training_dataset_revision": self.training_dataset_revision,
            "training_date": self.training_date,
            "model_checksum": self.model_checksum,
            "prediction": self.prediction,
            "calibrated_confidence": self.calibrated_confidence,
            "out_of_distribution": self.out_of_distribution,
            "known_limitations": self.known_limitations,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


class VelocityMLRuntime:
    def __init__(self, config: VelocityMLConfig) -> None:
        config.validate()
        self.config = config
        self._initialized = False
        self._metadata: Optional[Dict[str, Any]] = None

    @property
    def is_initialized(self) -> bool:
        return self._initialized

    def validate_model_artifact(self, model_path: str) -> MLInferenceResult:
        if not self.config.enabled:
            return MLInferenceResult(
                status=ScanStatus.SKIPPED_BY_CONFIG,
                profile=self.config.model_profile,
                known_limitations=["Velocity ML Beta is disabled by configuration."],
            )
        p = Path(model_path)
        meta_path = p.with_suffix(".meta.json")
        if not p.is_file() or not meta_path.is_file():
            return MLInferenceResult(
                status=ScanStatus.UNAVAILABLE,
                profile=self.config.model_profile,
                known_limitations=["No validated ML model artifact is installed."],
                diagnostics=[Diagnostic("ml_model_missing", "warning", "Model artifact or .meta.json not found", target=model_path)],
            )
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return MLInferenceResult(
                status=ScanStatus.FAILED,
                profile=self.config.model_profile,
                diagnostics=[Diagnostic("ml_meta_invalid", "error", str(exc), target=str(meta_path))],
            )

        required_fields = (
            "model_id",
            "model_version",
            "feature_extractor_version",
            "training_dataset_revision",
            "training_date",
            "sha256",
            "validated",
        )
        missing = [k for k in required_fields if k not in meta]
        if missing:
            return MLInferenceResult(
                status=ScanStatus.FAILED,
                profile=self.config.model_profile,
                diagnostics=[Diagnostic("ml_meta_incomplete", "error", f"Missing metadata fields: {missing}")],
            )
        if not meta.get("validated", False):
            return MLInferenceResult(
                status=ScanStatus.UNAVAILABLE,
                profile=self.config.model_profile,
                model_id=str(meta["model_id"]),
                model_version=str(meta["model_version"]),
                known_limitations=["Model artifact is marked unvalidated and cannot be used for inference."],
                diagnostics=[Diagnostic("ml_model_unvalidated", "warning", "Refusing to run unvalidated model artifact")],
            )
        actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual_sha.lower() != str(meta["sha256"]).lower():
            return MLInferenceResult(
                status=ScanStatus.FAILED,
                profile=self.config.model_profile,
                diagnostics=[Diagnostic("ml_checksum_mismatch", "error", "Model SHA-256 checksum mismatch", target=model_path)],
            )
        if str(meta["feature_extractor_version"]) != FEATURE_EXTRACTOR_VERSION:
            return MLInferenceResult(
                status=ScanStatus.FAILED,
                profile=self.config.model_profile,
                diagnostics=[Diagnostic("ml_feature_version_mismatch", "error", "Feature extractor version mismatch")],
            )
        self._metadata = meta
        self._initialized = True
        return MLInferenceResult(
            status=ScanStatus.COMPLETED,
            profile=self.config.model_profile,
            model_id=str(meta["model_id"]),
            model_version=str(meta["model_version"]),
            training_dataset_revision=str(meta["training_dataset_revision"]),
            training_date=str(meta["training_date"]),
            model_checksum=actual_sha,
            known_limitations=["Validated model artifact verified; ML outputs are advisory leads only."],
        )

    def predict(self, features: Dict[str, float]) -> MLInferenceResult:
        if not self.config.enabled:
            return MLInferenceResult(
                status=ScanStatus.SKIPPED_BY_CONFIG,
                profile=self.config.model_profile,
                known_limitations=["Velocity ML Beta is disabled by configuration; no model runtime initialized."],
            )
        if not self.config.model_path:
            return MLInferenceResult(
                status=ScanStatus.UNAVAILABLE,
                profile=self.config.model_profile,
                known_limitations=["No validated production model is shipped yet; deterministic engine remains primary."],
                diagnostics=[Diagnostic("ml_no_model_configured", "info", "velocity_ml.model_path is null")],
            )
        check = self.validate_model_artifact(self.config.model_path)
        if check.status != ScanStatus.COMPLETED:
            return check
        return MLInferenceResult(
            status=ScanStatus.UNAVAILABLE,
            profile=self.config.model_profile,
            model_id=check.model_id,
            model_version=check.model_version,
            training_dataset_revision=check.training_dataset_revision,
            training_date=check.training_date,
            model_checksum=check.model_checksum,
            known_limitations=["Optional ML backend (lightgbm/scikit-learn) is not installed in this environment."],
            diagnostics=[Diagnostic("ml_backend_unavailable", "warning", "Optional ML runtime libraries are not installed")],
        )
