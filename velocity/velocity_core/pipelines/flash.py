from typing import List, Optional

from ..discovery import discover_minecraft_instances
from ..evidence import ScanReport
from ..status import StageResult
from .base import BasePipeline


class FlashPipeline(BasePipeline):
    mode_name = "flash"

    def run(self, targets: Optional[List[str]] = None) -> ScanReport:
        report = self._new_report()
        jar_paths: List[str] = []

        if targets:
            jar_paths = self._collect_jar_paths(targets)
            disc_stage = StageResult("instance_discovery", report.overall_status)
            disc_stage.metrics["mode"] = "explicit_targets"
            disc_stage.metrics["target_count"] = len(targets)
            report.stages.append(disc_stage)
        else:
            disc = discover_minecraft_instances()
            disc_stage = StageResult("instance_discovery", disc.status, diagnostics=list(disc.diagnostics))
            disc_stage.metrics["instances_found"] = len(disc.instances)
            report.stages.append(disc_stage)
            for inst in disc.instances:
                jar_paths.extend(inst.mod_jars)

        self._scan_jars(
            jar_paths,
            report,
            max_classes=self.config.scanner.scan_class_limit_standard,
        )
        return self._finalize(report)
