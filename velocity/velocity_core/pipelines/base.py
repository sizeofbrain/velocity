from abc import ABC, abstractmethod
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import List, Optional

from ..bytecode import extract_jar_features
from ..config import VelocityConfig
from ..evidence import EvidenceRecord, FingerprintMatchResult, ScanReport
from ..fingerprints import FingerprintDatabase, FingerprintMatcher
from ..hashing import ContentHashCache, hash_files_parallel
from ..ml_beta import VelocityMLRuntime, extract_ml_features
from ..platforms import PlatformAdapter, get_platform_adapter
from ..status import ScanStatus, StageResult


class BasePipeline(ABC):
    mode_name: str = "base"

    def __init__(
        self,
        config: Optional[VelocityConfig] = None,
        database: Optional[FingerprintDatabase] = None,
        platform_adapter: Optional[PlatformAdapter] = None,
        hash_cache: Optional[ContentHashCache] = None,
    ) -> None:
        self.config = config or VelocityConfig()
        self.config.validate()
        self.database = database or FingerprintDatabase(revision="local-empty")
        self.matcher = FingerprintMatcher(self.database)
        self.platform = platform_adapter or get_platform_adapter()
        self.hash_cache = hash_cache
        self.ml_runtime = VelocityMLRuntime(self.config.velocity_ml)

    def _new_report(self) -> ScanReport:
        now = datetime.now(timezone.utc).isoformat()
        cap = self.platform.capability_report()
        return ScanReport(
            mode=self.mode_name,
            started_at=now,
            completed_at=now,
            platform_name=cap.platform_name,
            ml_enabled=self.config.velocity_ml.enabled,
            database_revision=self.database.revision,
            capabilities=cap.to_dict(),
        )

    def _collect_jar_paths(self, target_paths: List[str]) -> List[str]:
        jars: List[str] = []
        for tp in target_paths:
            p = Path(tp)
            if p.is_file() and p.suffix.lower() in (".jar", ".zip"):
                jars.append(str(p))
            elif p.is_dir():
                for child in sorted(p.rglob("*")):
                    if child.is_file() and child.suffix.lower() in (".jar", ".zip"):
                        jars.append(str(child))
        return list(dict.fromkeys(jars))

    def _scan_jars(
        self,
        jar_paths: List[str],
        report: ScanReport,
        max_classes: int,
    ) -> None:
        hash_stage = StageResult("parallel_hashing", ScanStatus.COMPLETED)
        hashes_map = hash_files_parallel(jar_paths, max_workers=4, cache=self.hash_cache)
        failed_hashes = sum(1 for v in hashes_map.values() if v is None)
        hash_stage.metrics["total_jars"] = len(jar_paths)
        hash_stage.metrics["failed_hashes"] = failed_hashes
        if failed_hashes > 0:
            hash_stage.status = ScanStatus.PARTIALLY_COMPLETED
        report.stages.append(hash_stage)

        extract_stage = StageResult("jar_fingerprint_matching", ScanStatus.COMPLETED)
        partial = False
        for idx, jp in enumerate(jar_paths, 1):
            fh = hashes_map.get(jp)
            feats = extract_jar_features(
                jp,
                limits=self.config.archive_limits,
                max_classes=max_classes,
            )
            ev_id = f"ev-{self.mode_name}-{idx:04d}"
            report.evidence.append(
                EvidenceRecord(
                    evidence_id=ev_id,
                    source=self.mode_name,
                    kind="jar_static_features",
                    target_path=jp,
                    summary=f"{feats.class_count} classes, loader={feats.loader or 'unknown'}, status={feats.status.value}",
                    details={
                        "sha256": fh.sha256 if fh else None,
                        "mod_id": feats.mod_id,
                        "api_indicators": feats.api_indicators,
                        "obfuscation_indicators": feats.obfuscation_indicators,
                    },
                )
            )
            if feats.status != ScanStatus.COMPLETED:
                partial = True
                report.diagnostics.extend(feats.diagnostics)

            match: FingerprintMatchResult = self.matcher.match(fh, feats, evidence_ids=[ev_id])
            report.matches.append(match)

            if self.config.velocity_ml.enabled:
                ml_vec = extract_ml_features(feats)
                ml_res = self.ml_runtime.predict(ml_vec)
                report.ml_results.append({"target_path": jp, **ml_res.to_dict()})

        if partial:
            extract_stage.status = ScanStatus.PARTIALLY_COMPLETED
        extract_stage.metrics["evaluated_jars"] = len(jar_paths)
        report.stages.append(extract_stage)

    def _finalize(self, report: ScanReport) -> ScanReport:
        report.completed_at = datetime.now(timezone.utc).isoformat()
        statuses = {s.status for s in report.stages}
        if ScanStatus.FAILED in statuses:
            report.overall_status = ScanStatus.PARTIALLY_COMPLETED if ScanStatus.COMPLETED in statuses else ScanStatus.FAILED
        elif statuses & {ScanStatus.PARTIALLY_COMPLETED, ScanStatus.INSUFFICIENT_PERMISSIONS, ScanStatus.UNAVAILABLE}:
            report.overall_status = ScanStatus.PARTIALLY_COMPLETED
        else:
            report.overall_status = ScanStatus.COMPLETED
        return report

    @abstractmethod
    def run(self, targets: Optional[List[str]] = None) -> ScanReport:
        raise NotImplementedError
