import io
import os
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .config import ArchiveLimits
from .paths import validate_archive_entry_path
from .status import Diagnostic, ScanStatus


CLASS_MAGIC = b"\xca\xfe\xba\xbe"
ZIP_MAGIC = b"PK\x03\x04"


@dataclass(frozen=True)
class ArchiveEntryInfo:
    path: str
    kind: str
    uncompressed_size: int
    compressed_size: int
    depth: int
    disguised_class: bool = False
    disguised_archive: bool = False


@dataclass
class ArchiveInspectionResult:
    source_path: str
    status: ScanStatus
    entries: List[ArchiveEntryInfo] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)
    duplicate_entries: List[str] = field(default_factory=list)
    traversal_entries: List[str] = field(default_factory=list)
    oversized_entries: List[str] = field(default_factory=list)
    nested_archives: List[str] = field(default_factory=list)
    unreadable_entries: List[str] = field(default_factory=list)
    local_header_count: int = 0
    expected_header_count: int = 0
    total_uncompressed_bytes: int = 0
    budget_exceeded: bool = False


class SafeArchiveReader:
    def __init__(self, limits: Optional[ArchiveLimits] = None) -> None:
        self.limits = limits or ArchiveLimits()
        self.limits.validate()

    @staticmethod
    def count_local_headers(path: str) -> int:
        count = 0
        carry = b""
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                data = carry + chunk
                idx = 0
                while True:
                    pos = data.find(ZIP_MAGIC, idx)
                    if pos < 0:
                        break
                    count += 1
                    idx = pos + 1
                carry = data[-3:] if len(data) >= 3 else data
        return count

    def inspect(self, path: str) -> ArchiveInspectionResult:
        if not os.path.isfile(path):
            res = ArchiveInspectionResult(source_path=path, status=ScanStatus.UNAVAILABLE)
            res.diagnostics.append(
                Diagnostic("archive_not_found", "error", "Archive file does not exist", target=path)
            )
            return res

        res = ArchiveInspectionResult(source_path=path, status=ScanStatus.COMPLETED)
        try:
            res.local_header_count = self.count_local_headers(path)
        except OSError as exc:
            res.status = ScanStatus.FAILED
            res.diagnostics.append(
                Diagnostic(
                    "archive_read_error",
                    "error",
                    f"Could not read archive bytes: {exc}",
                    target=path,
                    exception_type=type(exc).__name__,
                )
            )
            return res

        try:
            with zipfile.ZipFile(path, "r") as zf:
                res.expected_header_count = len(zf.infolist())
                self._walk_archive(zf, "", 0, res)
        except zipfile.BadZipFile as exc:
            res.status = ScanStatus.FAILED
            res.diagnostics.append(
                Diagnostic(
                    "malformed_archive",
                    "error",
                    f"Invalid ZIP/JAR archive: {exc}",
                    target=path,
                    exception_type=type(exc).__name__,
                )
            )
            return res
        except PermissionError as exc:
            res.status = ScanStatus.INSUFFICIENT_PERMISSIONS
            res.diagnostics.append(
                Diagnostic(
                    "permission_denied",
                    "error",
                    f"Permission denied opening archive: {exc}",
                    target=path,
                    exception_type=type(exc).__name__,
                )
            )
            return res
        except OSError as exc:
            res.status = ScanStatus.FAILED
            res.diagnostics.append(
                Diagnostic(
                    "archive_io_error",
                    "error",
                    f"I/O error inspecting archive: {exc}",
                    target=path,
                    exception_type=type(exc).__name__,
                )
            )
            return res

        if res.local_header_count >= res.expected_header_count + 2:
            res.diagnostics.append(
                Diagnostic(
                    "hidden_local_headers",
                    "warning",
                    f"Archive contains {res.local_header_count - res.expected_header_count} more local headers than central directory entries",
                    target=path,
                )
            )

        if res.unreadable_entries or res.oversized_entries or res.budget_exceeded:
            if res.status == ScanStatus.COMPLETED:
                res.status = ScanStatus.PARTIALLY_COMPLETED

        return res

    def _read_bounded(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> Tuple[Optional[bytes], Optional[str]]:
        buf = io.BytesIO()
        total = 0
        try:
            with zf.open(info, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        return None, "decompressed_size_exceeded"
                    buf.write(chunk)
            return buf.getvalue(), None
        except (zipfile.BadZipFile, RuntimeError, OSError, ValueError) as exc:
            return None, f"{type(exc).__name__}: {exc}"

    def _walk_archive(
        self,
        zf: zipfile.ZipFile,
        prefix: str,
        depth: int,
        res: ArchiveInspectionResult,
    ) -> None:
        seen_names: Dict[str, bool] = {}
        for info in zf.infolist():
            if len(res.entries) >= self.limits.max_entries:
                res.budget_exceeded = True
                res.diagnostics.append(
                    Diagnostic(
                        "entry_limit_exceeded",
                        "warning",
                        f"Archive entry limit ({self.limits.max_entries}) reached",
                        target=prefix or res.source_path,
                    )
                )
                return

            full_path = prefix + info.filename
            if info.filename in seen_names:
                res.duplicate_entries.append(full_path)
                res.diagnostics.append(
                    Diagnostic(
                        "duplicate_entry",
                        "warning",
                        "Duplicate ZIP entry path detected",
                        target=full_path,
                    )
                )
            else:
                seen_names[info.filename] = True

            ok_path, path_reason = validate_archive_entry_path(info.filename)
            if not ok_path:
                res.traversal_entries.append(full_path)
                res.diagnostics.append(
                    Diagnostic(
                        "unsafe_entry_path",
                        "warning",
                        f"Rejected unsafe archive entry path ({path_reason})",
                        target=full_path,
                    )
                )
                continue

            if info.is_dir():
                res.entries.append(
                    ArchiveEntryInfo(
                        path=full_path,
                        kind="dir",
                        uncompressed_size=0,
                        compressed_size=0,
                        depth=depth,
                    )
                )
                continue

            uncompressed = info.file_size
            compressed = info.compress_size
            if uncompressed > self.limits.max_entry_bytes:
                res.oversized_entries.append(full_path)
                res.diagnostics.append(
                    Diagnostic(
                        "oversized_entry",
                        "warning",
                        f"Entry exceeds max_entry_bytes ({uncompressed} > {self.limits.max_entry_bytes})",
                        target=full_path,
                    )
                )
                continue

            if compressed > 0 and (uncompressed / compressed) > self.limits.max_compression_ratio and uncompressed > 1024 * 1024:
                res.oversized_entries.append(full_path)
                res.diagnostics.append(
                    Diagnostic(
                        "zip_bomb_ratio",
                        "warning",
                        f"Suspicious compression ratio ({uncompressed / compressed:.1f}x)",
                        target=full_path,
                    )
                )
                continue

            if res.total_uncompressed_bytes + uncompressed > self.limits.max_total_uncompressed_bytes:
                res.budget_exceeded = True
                res.diagnostics.append(
                    Diagnostic(
                        "uncompressed_budget_exceeded",
                        "warning",
                        f"Total uncompressed budget ({self.limits.max_total_uncompressed_bytes}) exceeded",
                        target=full_path,
                    )
                )
                return

            res.total_uncompressed_bytes += uncompressed

            lower_name = info.filename.lower()
            is_class_ext = lower_name.endswith(".class")
            is_archive_ext = lower_name.endswith((".jar", ".zip"))
            disguised_class = False
            disguised_archive = False
            kind = "class" if is_class_ext else ("archive" if is_archive_ext else "other")

            head, head_err = self._read_bounded(zf, info, 4)
            if head_err is not None and head_err != "decompressed_size_exceeded":
                res.unreadable_entries.append(full_path)
                res.diagnostics.append(
                    Diagnostic(
                        "unreadable_entry",
                        "warning",
                        f"Failed reading entry header: {head_err}",
                        target=full_path,
                    )
                )
                continue
            if head is None:
                try:
                    with zf.open(info, "r") as stream:
                        head = stream.read(4)
                except (zipfile.BadZipFile, RuntimeError, OSError, ValueError) as exc:
                    res.unreadable_entries.append(full_path)
                    res.diagnostics.append(
                        Diagnostic(
                            "unreadable_entry",
                            "warning",
                            f"Failed probing entry magic: {exc}",
                            target=full_path,
                            exception_type=type(exc).__name__,
                        )
                    )
                    continue

            if head == CLASS_MAGIC and not is_class_ext:
                kind = "class"
                disguised_class = True
                res.diagnostics.append(
                    Diagnostic(
                        "disguised_class",
                        "warning",
                        "Java class magic (0xCAFEBABE) found under non-.class extension",
                        target=full_path,
                    )
                )
            elif head == ZIP_MAGIC and not is_archive_ext:
                kind = "archive"
                disguised_archive = True
                res.diagnostics.append(
                    Diagnostic(
                        "disguised_archive",
                        "warning",
                        "ZIP/JAR magic (PK\\x03\\x04) found under non-archive extension",
                        target=full_path,
                    )
                )

            res.entries.append(
                ArchiveEntryInfo(
                    path=full_path,
                    kind=kind,
                    uncompressed_size=uncompressed,
                    compressed_size=compressed,
                    depth=depth,
                    disguised_class=disguised_class,
                    disguised_archive=disguised_archive,
                )
            )

            if kind == "archive":
                res.nested_archives.append(full_path)
                if depth >= self.limits.max_nesting_depth:
                    res.unreadable_entries.append(full_path)
                    res.diagnostics.append(
                        Diagnostic(
                            "max_nesting_depth_exceeded",
                            "warning",
                            f"Nested archive exceeds max_nesting_depth ({self.limits.max_nesting_depth})",
                            target=full_path,
                        )
                    )
                    continue

                raw_nested, nested_err = self._read_bounded(zf, info, self.limits.max_entry_bytes)
                if nested_err is not None or raw_nested is None:
                    res.unreadable_entries.append(full_path)
                    res.diagnostics.append(
                        Diagnostic(
                            "nested_archive_read_error",
                            "warning",
                            f"Could not read nested archive: {nested_err}",
                            target=full_path,
                        )
                    )
                    continue

                try:
                    with zipfile.ZipFile(io.BytesIO(raw_nested), "r") as nested_zf:
                        if info.compress_type == zipfile.ZIP_STORED:
                            res.expected_header_count += len(nested_zf.infolist())
                        self._walk_archive(nested_zf, full_path + "!/", depth + 1, res)
                except (zipfile.BadZipFile, RuntimeError, OSError, ValueError) as exc:
                    res.unreadable_entries.append(full_path)
                    res.diagnostics.append(
                        Diagnostic(
                            "nested_archive_malformed",
                            "warning",
                            f"Could not open nested archive: {exc}",
                            target=full_path,
                            exception_type=type(exc).__name__,
                        )
                    )
