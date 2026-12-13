from typing import List, Tuple

from ..status import ScanStatus, StageResult
from .base import CapabilityDeclaration, PlatformAdapter, PlatformCapabilityReport, ProcessSummary


class AndroidPlatformAdapter(PlatformAdapter):
    platform_name = "android"

    def is_elevated(self) -> bool:
        return False

    def capability_report(self) -> PlatformCapabilityReport:
        caps = [
            CapabilityDeclaration(
                "user_selected_archive_scanning",
                supported=True,
                requires_admin=False,
                status=ScanStatus.COMPLETED,
                notes="Offline JAR/ZIP analysis on user-selected files and accessible shared storage.",
            ),
            CapabilityDeclaration(
                "local_fingerprint_matching",
                supported=True,
                requires_admin=False,
                status=ScanStatus.COMPLETED,
                notes="Deterministic offline fingerprint database matching.",
            ),
            CapabilityDeclaration(
                "cross_app_process_and_memory_inspection",
                supported=False,
                requires_admin=False,
                status=ScanStatus.UNSUPPORTED,
                notes="Blocked by Android application sandbox; Velocity does not attempt sandbox bypass.",
            ),
        ]
        return PlatformCapabilityReport(platform_name=self.platform_name, is_elevated=False, capabilities=caps)

    def list_minecraft_processes(self) -> Tuple[StageResult, List[ProcessSummary]]:
        st = StageResult("android_process_inventory", ScanStatus.UNSUPPORTED)
        st.add_diagnostic(
            "android_sandbox",
            "info",
            "Inspecting other apps' processes or private files is unsupported under Android sandboxing",
        )
        return st, []

    def collect_platform_forensics(self) -> List[StageResult]:
        st = StageResult("android_sandbox_boundary", ScanStatus.UNSUPPORTED)
        st.add_diagnostic(
            "android_scoped_only",
            "info",
            "Only user-selected archives and accessible shared storage are inspected on Android",
        )
        return [st]
