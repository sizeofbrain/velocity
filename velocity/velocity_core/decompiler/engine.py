from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

from ..bytecode import JarFeatureExtraction, extract_jar_features
from ..config import ArchiveLimits
from ..hashing import compute_file_hashes
from ..status import Diagnostic, ScanStatus


@dataclass
class DecompilerConfig:
    engine: str = "vineflower"
    asm_jar_path: Optional[str] = None
    vineflower_jar_path: Optional[str] = None
    cfr_jar_path: Optional[str] = None
    timeout_seconds: int = 60
    max_memory_mb: int = 512
    cache_dir: Optional[str] = None
    analyzer_version: str = "2.0.0"


@dataclass
class DecompilerResult:
    target_path: str
    status: ScanStatus
    sha256: Optional[str] = None
    stage_statuses: Dict[str, str] = field(default_factory=dict)
    static_features: Optional[JarFeatureExtraction] = None
    asm_data: Optional[Dict[str, Any]] = None
    decompiled_files: List[str] = field(default_factory=list)
    decompiler_engine_used: Optional[str] = None
    diagnostics: List[Diagnostic] = field(default_factory=list)
    from_cache: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_path": self.target_path,
            "status": self.status.value,
            "sha256": self.sha256,
            "stage_statuses": dict(self.stage_statuses),
            "asm_class_count": self.asm_data.get("class_count", 0) if self.asm_data else 0,
            "asm_failed_classes": self.asm_data.get("failed_classes", []) if self.asm_data else [],
            "decompiled_file_count": len(self.decompiled_files),
            "decompiler_engine_used": self.decompiler_engine_used,
            "from_cache": self.from_cache,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


class DecompilerEngine:
    def __init__(
        self,
        config: Optional[DecompilerConfig] = None,
        limits: Optional[ArchiveLimits] = None,
    ) -> None:
        self.config = config or DecompilerConfig()
        self.limits = limits or ArchiveLimits()

    def _java_bin(self) -> Optional[str]:
        return shutil.which("java")

    def _cache_file(self, sha256_hex: str) -> Optional[Path]:
        if not self.config.cache_dir:
            return None
        return Path(self.config.cache_dir) / f"{sha256_hex}_{self.config.analyzer_version}_{self.config.engine}.json"

    def analyze(self, jar_path: str, run_decompiler: bool = False) -> DecompilerResult:
        if not os.path.isfile(jar_path):
            res = DecompilerResult(target_path=jar_path, status=ScanStatus.UNAVAILABLE)
            res.stage_statuses["archive_validation"] = ScanStatus.UNAVAILABLE.value
            res.diagnostics.append(Diagnostic("jar_not_found", "error", "Target JAR not found", target=jar_path))
            return res

        hashes = compute_file_hashes(jar_path)
        cache_path = self._cache_file(hashes.sha256)
        if cache_path and cache_path.is_file():
            try:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                return DecompilerResult(
                    target_path=jar_path,
                    status=ScanStatus(cached["status"]),
                    sha256=hashes.sha256,
                    stage_statuses=cached.get("stage_statuses", {}),
                    asm_data=cached.get("asm_data"),
                    decompiled_files=cached.get("decompiled_files", []),
                    decompiler_engine_used=cached.get("decompiler_engine_used"),
                    from_cache=True,
                )
            except (OSError, ValueError, KeyError):
                pass

        res = DecompilerResult(target_path=jar_path, status=ScanStatus.COMPLETED, sha256=hashes.sha256)
        features = extract_jar_features(jar_path, limits=self.limits)
        res.static_features = features
        res.stage_statuses["static_extraction"] = features.status.value
        res.diagnostics.extend(features.diagnostics)

        if features.status in (ScanStatus.FAILED, ScanStatus.UNAVAILABLE, ScanStatus.INSUFFICIENT_PERMISSIONS):
            res.status = features.status
            return res

        java_bin = self._java_bin()
        if not java_bin:
            res.stage_statuses["asm_bytecode"] = ScanStatus.UNAVAILABLE.value
            res.diagnostics.append(Diagnostic("java_unavailable", "warning", "Java runtime not found on PATH"))
            if run_decompiler:
                res.stage_statuses["decompilation"] = ScanStatus.UNAVAILABLE.value
                res.status = ScanStatus.PARTIALLY_COMPLETED
            return res

        if self.config.asm_jar_path and os.path.isfile(self.config.asm_jar_path):
            asm_status, asm_data, asm_diag = self._run_asm(java_bin, self.config.asm_jar_path, jar_path)
            res.stage_statuses["asm_bytecode"] = asm_status.value
            res.asm_data = asm_data
            if asm_diag:
                res.diagnostics.append(asm_diag)
            if asm_status != ScanStatus.COMPLETED:
                res.status = ScanStatus.PARTIALLY_COMPLETED
        else:
            res.stage_statuses["asm_bytecode"] = ScanStatus.UNAVAILABLE.value
            res.diagnostics.append(
                Diagnostic("asm_jar_missing", "info", "ASM analyzer JAR not configured; static Python extraction used")
            )

        if not run_decompiler:
            res.stage_statuses["decompilation"] = ScanStatus.SKIPPED_BY_CONFIG.value
        else:
            dec_status, files, diag = self._run_decompiler(java_bin, jar_path)
            res.stage_statuses["decompilation"] = dec_status.value
            res.decompiled_files = files
            if diag:
                res.diagnostics.append(diag)
            if dec_status == ScanStatus.COMPLETED:
                res.decompiler_engine_used = self.config.engine
            else:
                res.status = ScanStatus.PARTIALLY_COMPLETED

        if cache_path:
            try:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                payload = {
                    "status": res.status.value,
                    "stage_statuses": res.stage_statuses,
                    "asm_data": res.asm_data,
                    "decompiled_files": res.decompiled_files,
                    "decompiler_engine_used": res.decompiler_engine_used,
                }
                cache_path.write_text(json.dumps(payload), encoding="utf-8")
            except OSError:
                pass

        return res

    def _run_asm(self, java_bin: str, asm_jar: str, jar_path: str):
        cmd = [java_bin, f"-Xmx{self.config.max_memory_mb}m", "-jar", asm_jar, jar_path]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return ScanStatus.FAILED, None, Diagnostic("asm_timeout", "error", "ASM bytecode analysis timed out", target=jar_path)
        except OSError as exc:
            return ScanStatus.FAILED, None, Diagnostic("asm_exec_error", "error", str(exc), target=jar_path)

        if proc.returncode != 0:
            return (
                ScanStatus.FAILED,
                None,
                Diagnostic("asm_failed", "error", proc.stderr.strip() or f"exit code {proc.returncode}", target=jar_path),
            )
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return ScanStatus.FAILED, None, Diagnostic("asm_bad_json", "error", str(exc), target=jar_path)

        failed = data.get("failed_classes", [])
        if failed:
            return (
                ScanStatus.PARTIALLY_COMPLETED,
                data,
                Diagnostic("asm_partial_classes", "warning", f"{len(failed)} class(es) failed ASM parsing", target=jar_path),
            )
        return ScanStatus.COMPLETED, data, None

    def _run_decompiler(self, java_bin: str, jar_path: str):
        engine = self.config.engine.lower()
        tool_jar = self.config.vineflower_jar_path if engine == "vineflower" else self.config.cfr_jar_path
        if not tool_jar or not os.path.isfile(tool_jar):
            return (
                ScanStatus.UNAVAILABLE,
                [],
                Diagnostic("decompiler_jar_missing", "warning", f"Configured {engine} JAR is not installed"),
            )
        with tempfile.TemporaryDirectory(prefix="velocity_dec_") as out_dir:
            if engine == "vineflower":
                cmd = [java_bin, f"-Xmx{self.config.max_memory_mb}m", "-jar", tool_jar, jar_path, out_dir]
            elif engine == "cfr":
                cmd = [java_bin, f"-Xmx{self.config.max_memory_mb}m", "-jar", tool_jar, jar_path, "--outputdir", out_dir]
            else:
                return ScanStatus.UNSUPPORTED, [], Diagnostic("unsupported_decompiler", "error", f"Unknown engine: {engine}")
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.config.timeout_seconds)
            except subprocess.TimeoutExpired:
                return ScanStatus.FAILED, [], Diagnostic("decompiler_timeout", "error", f"{engine} timed out", target=jar_path)
            except OSError as exc:
                return ScanStatus.FAILED, [], Diagnostic("decompiler_exec_error", "error", str(exc), target=jar_path)

            produced = sorted(
                str(p.relative_to(out_dir))
                for p in Path(out_dir).rglob("*.java")
            )
            if proc.returncode != 0:
                status = ScanStatus.PARTIALLY_COMPLETED if produced else ScanStatus.FAILED
                return status, produced, Diagnostic("decompiler_nonzero", "warning", proc.stderr.strip()[:300], target=jar_path)
            return ScanStatus.COMPLETED, produced, None
