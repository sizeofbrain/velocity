from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..status import Diagnostic, ScanStatus, StageResult


@dataclass(frozen=True)
class CapabilityDeclaration:
    name: str
    supported: bool
    requires_admin: bool
    status: ScanStatus
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "supported": self.supported,
            "requires_admin": self.requires_admin,
            "status": self.status.value,
            "notes": self.notes,
        }


@dataclass
class PlatformCapabilityReport:
    platform_name: str
    is_elevated: bool
    capabilities: List[CapabilityDeclaration] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform_name": self.platform_name,
            "is_elevated": self.is_elevated,
            "capabilities": [c.to_dict() for c in self.capabilities],
        }


@dataclass
class ProcessSummary:
    pid: int
    name: str
    cmdline: List[str] = field(default_factory=list)
    cwd: Optional[str] = None
    exe: Optional[str] = None
    is_minecraft_jvm: bool = False
    open_jars: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "name": self.name,
            "cmdline": self.cmdline,
            "cwd": self.cwd,
            "exe": self.exe,
            "is_minecraft_jvm": self.is_minecraft_jvm,
            "open_jars": self.open_jars,
        }


class PlatformAdapter(ABC):
    platform_name: str = "unknown"

    @abstractmethod
    def is_elevated(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def capability_report(self) -> PlatformCapabilityReport:
        raise NotImplementedError

    @abstractmethod
    def list_minecraft_processes(self) -> tuple[StageResult, List[ProcessSummary]]:
        raise NotImplementedError

    @abstractmethod
    def collect_platform_forensics(self) -> List[StageResult]:
        raise NotImplementedError
