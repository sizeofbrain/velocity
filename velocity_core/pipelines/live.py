from typing import List, Optional

from ..evidence import EvidenceRecord, ScanReport
from ..status import ScanStatus
from .base import BasePipeline


class LivePipeline(BasePipeline):
    mode_name = "live"

    def run(self, targets: Optional[List[str]] = None) -> ScanReport:
        report = self._new_report()
        proc_stage, procs = self.platform.list_minecraft_processes()
        report.stages.append(proc_stage)

        live_jars: List[str] = []
        for idx, proc in enumerate(procs, 1):
            report.evidence.append(
                EvidenceRecord(
                    evidence_id=f"ev-live-proc-{idx:04d}",
                    source="live",
                    kind="jvm_process",
                    target_path=proc.exe or f"pid:{proc.pid}",
                    summary=f"PID {proc.pid} ({proc.name}), open_jars={len(proc.open_jars)}",
                    details=proc.to_dict(),
                )
            )
            live_jars.extend(proc.open_jars)

        if targets:
            live_jars.extend(self._collect_jar_paths(targets))

        unique_jars = list(dict.fromkeys(live_jars))
        if unique_jars:
            self._scan_jars(
                unique_jars,
                report,
                max_classes=self.config.scanner.scan_class_limit_standard,
            )

        for st in self.platform.collect_platform_forensics():
            if st.stage_name != proc_stage.stage_name:
                report.stages.append(st)

        return self._finalize(report)
