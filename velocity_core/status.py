from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ScanStatus(str, Enum):
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    INSUFFICIENT_PERMISSIONS = "insufficient_permissions"
    FAILED = "failed"
    SKIPPED_BY_CONFIG = "skipped_by_config"

    def is_clean_complete(self) -> bool:
        return self == ScanStatus.COMPLETED


@dataclass(frozen=True)
class Diagnostic:
    code: str
    severity: str
    message: str
    target: Optional[str] = None
    exception_type: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "target": self.target,
            "exception_type": self.exception_type,
        }


@dataclass
class StageResult:
    stage_name: str
    status: ScanStatus
    diagnostics: List[Diagnostic] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def add_diagnostic(
        self,
        code: str,
        severity: str,
        message: str,
        target: Optional[str] = None,
        exception_type: Optional[str] = None,
    ) -> None:
        self.diagnostics.append(
            Diagnostic(
                code=code,
                severity=severity,
                message=message,
                target=target,
                exception_type=exception_type,
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage_name": self.stage_name,
            "status": self.status.value,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "metrics": dict(self.metrics),
        }
