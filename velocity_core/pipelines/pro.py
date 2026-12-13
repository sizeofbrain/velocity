from pathlib import Path
from typing import List, Optional

from ..decompiler import DecompilerConfig, DecompilerEngine
from ..discovery import discover_minecraft_instances
from ..evidence import EvidenceRecord, ScanReport
from ..status import ScanStatus, StageResult
from .base import BasePipeline


class ProPipeline(BasePipeline):
    mode_name = "pro"

    def __init__(
        self,
        decompiler_config: Optional[DecompilerConfig] = None,
        run_decompiler: bool = False,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.decompiler_engine = DecompilerEngine(
            config=decompiler_config or DecompilerConfig(),
            limits=self.config.archive_limits,
        )
        self.run_decompiler = run_decompiler

    def run(self, targets: Optional[List[str]] = None) -> ScanReport:
        report = self._new_report()
        jar_paths: List[str] = []
        instance_dirs: List[str] = []

        if targets:
            jar_paths = self._collect_jar_paths(targets)
            for t in targets:
                if Path(t).is_dir():
                    instance_dirs.append(t)
        else:
            disc = discover_minecraft_instances()
            disc_stage = StageResult("instance_discovery", disc.status, diagnostics=list(disc.diagnostics))
            disc_stage.metrics["instances_found"] = len(disc.instances)
            report.stages.append(disc_stage)
            for inst in disc.instances:
                jar_paths.extend(inst.mod_jars)
                instance_dirs.append(inst.instance_path)

        self._scan_jars(
            jar_paths,
            report,
            max_classes=self.config.scanner.scan_class_limit_paranoid,
        )

        dec_stage = StageResult("decompiler_bytecode_engine", ScanStatus.COMPLETED)
        partial_dec = False
        for idx, jp in enumerate(jar_paths, 1):
            dres = self.decompiler_engine.analyze(jp, run_decompiler=self.run_decompiler)
            if dres.status != ScanStatus.COMPLETED:
                partial_dec = True
            report.diagnostics.extend(dres.diagnostics)
            report.evidence.append(
                EvidenceRecord(
                    evidence_id=f"ev-pro-dec-{idx:04d}",
                    source="decompiler_engine",
                    kind="bytecode_analysis",
                    target_path=jp,
                    summary=f"status={dres.status.value}, asm_classes={dres.asm_data.get('class_count', 0) if dres.asm_data else 0}",
                    details=dres.to_dict(),
                )
            )
        if partial_dec:
            dec_stage.status = ScanStatus.PARTIALLY_COMPLETED
        dec_stage.metrics["analyzed_jars"] = len(jar_paths)
        report.stages.append(dec_stage)

        for plat_stage in self.platform.collect_platform_forensics():
            report.stages.append(plat_stage)

        return self._finalize(report)
