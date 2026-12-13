from dataclasses import dataclass, field
from typing import Any, Dict, Optional


VALID_ML_PROFILES = ("flash", "pro", "live")


@dataclass
class ArchiveLimits:
    max_entry_bytes: int = 64 * 1024 * 1024
    max_total_uncompressed_bytes: int = 256 * 1024 * 1024
    max_entries: int = 20000
    max_nesting_depth: int = 4
    max_compression_ratio: float = 100.0

    def validate(self) -> None:
        if self.max_entry_bytes <= 0:
            raise ValueError("max_entry_bytes must be positive")
        if self.max_total_uncompressed_bytes < self.max_entry_bytes:
            raise ValueError("max_total_uncompressed_bytes must be >= max_entry_bytes")
        if self.max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if self.max_nesting_depth < 0 or self.max_nesting_depth > 10:
            raise ValueError("max_nesting_depth must be between 0 and 10")
        if self.max_compression_ratio <= 1.0:
            raise ValueError("max_compression_ratio must be > 1.0")


@dataclass
class VelocityMLConfig:
    enabled: bool = False
    beta: bool = True
    allow_training: bool = False
    allow_model_updates: bool = False
    allow_network: bool = False
    model_profile: str = "flash"
    model_path: Optional[str] = None
    telemetry: bool = False
    experimental_features: bool = False

    def validate(self) -> None:
        for attr in (
            "enabled",
            "beta",
            "allow_training",
            "allow_model_updates",
            "allow_network",
            "telemetry",
            "experimental_features",
        ):
            if not isinstance(getattr(self, attr), bool):
                raise ValueError(f"velocity_ml.{attr} must be a boolean")
        if self.model_profile not in VALID_ML_PROFILES:
            raise ValueError(
                f"velocity_ml.model_profile must be one of {VALID_ML_PROFILES}"
            )
        if self.model_path is not None and not isinstance(self.model_path, str):
            raise ValueError("velocity_ml.model_path must be a string or null")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "beta": self.beta,
            "allow_training": self.allow_training,
            "allow_model_updates": self.allow_model_updates,
            "allow_network": self.allow_network,
            "model_profile": self.model_profile,
            "model_path": self.model_path,
            "telemetry": self.telemetry,
            "experimental_features": self.experimental_features,
        }


@dataclass
class ScannerConfig:
    allow_network: bool = False
    allow_auto_mutation: bool = False
    scan_class_limit_standard: int = 150
    scan_class_limit_paranoid: int = 100000
    confidence_cheat_threshold: int = 8
    confidence_suspicious_threshold: int = 3
    min_cheat_strings_for_flag: int = 4

    def validate(self) -> None:
        if not isinstance(self.allow_network, bool):
            raise ValueError("scanner.allow_network must be a boolean")
        if not isinstance(self.allow_auto_mutation, bool):
            raise ValueError("scanner.allow_auto_mutation must be a boolean")
        if self.scan_class_limit_standard <= 0:
            raise ValueError("scanner.scan_class_limit_standard must be positive")
        if self.scan_class_limit_paranoid < self.scan_class_limit_standard:
            raise ValueError("scanner.scan_class_limit_paranoid must be >= standard")


@dataclass
class VelocityConfig:
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    archive_limits: ArchiveLimits = field(default_factory=ArchiveLimits)
    velocity_ml: VelocityMLConfig = field(default_factory=VelocityMLConfig)

    def validate(self) -> None:
        self.scanner.validate()
        self.archive_limits.validate()
        self.velocity_ml.validate()

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "VelocityConfig":
        if not isinstance(raw, dict):
            raise ValueError("Configuration root must be a JSON object")
        cfg = cls(
            scanner=ScannerConfig(**raw.get("scanner", {})),
            archive_limits=ArchiveLimits(**raw.get("archive_limits", {})),
            velocity_ml=VelocityMLConfig(**raw.get("velocity_ml", {})),
        )
        cfg.validate()
        return cfg
