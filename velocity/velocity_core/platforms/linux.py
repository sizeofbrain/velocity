import os
from pathlib import Path
from typing import List, Tuple

from ..status import ScanStatus, StageResult
from .base import CapabilityDeclaration, PlatformAdapter, PlatformCapabilityReport, ProcessSummary


class LinuxPlatformAdapter(PlatformAdapter):
    platform_name = "linux"

    def is_elevated(self) -> bool:
        try:
            return os.getuid() == 0
        except AttributeError:
            return False

    def capability_report(self) -> PlatformCapabilityReport:
        has_proc = Path("/proc").is_dir()
        elevated = self.is_elevated()
        caps = [
            CapabilityDeclaration(
                "proc_process_and_jvm_inventory",
                supported=has_proc,
                requires_admin=False,
                status=ScanStatus.COMPLETED if has_proc else ScanStatus.UNAVAILABLE,
                notes="Read-only inspection of accessible /proc/<pid>/cmdline, cwd, exe, and open .jar file descriptors.",
            ),
            CapabilityDeclaration(
                "archive_and_fingerprint_scanning",
                supported=True,
                requires_admin=False,
                status=ScanStatus.COMPLETED,
                notes="Full offline archive, bytecode, and fingerprint analysis.",
            ),
            CapabilityDeclaration(
                "windows_ntfs_prefetch_registry_etw",
                supported=False,
                requires_admin=False,
                status=ScanStatus.UNSUPPORTED,
                notes="Windows-specific NTFS USN/ADS, Prefetch, Registry, and ETW APIs are not applicable on Linux.",
            ),
            CapabilityDeclaration(
                "auditd_or_journald_correlation",
                supported=elevated,
                requires_admin=True,
                status=ScanStatus.UNAVAILABLE if elevated else ScanStatus.INSUFFICIENT_PERMISSIONS,
                notes="System-wide audit logs require root or adm group membership.",
            ),
        ]
        return PlatformCapabilityReport(platform_name=self.platform_name, is_elevated=elevated, capabilities=caps)

    def list_minecraft_processes(self) -> Tuple[StageResult, List[ProcessSummary]]:
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            st = StageResult("linux_proc_inventory", ScanStatus.UNAVAILABLE)
            st.add_diagnostic("proc_unavailable", "warning", "/proc filesystem is unavailable")
            return st, []

        st = StageResult("linux_proc_inventory", ScanStatus.COMPLETED)
        found: List[ProcessSummary] = []
        denied = 0

        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                raw_cmd = (entry / "cmdline").read_bytes()
            except PermissionError:
                denied += 1
                continue
            except OSError:
                continue
            if not raw_cmd:
                continue
            args = [part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part]
            if not args:
                continue
            exe_name = os.path.basename(args[0]).lower()
            joined = " ".join(args).lower()
            is_java = "java" in exe_name
            is_mc = any(m in joined for m in ("net.minecraft", "--gamedir", "fabricmc", "minecraftforge", "quiltmc"))
            if not (is_java and is_mc):
                continue

            cwd = None
            exe = None
            open_jars: List[str] = []
            try:
                cwd = os.readlink(entry / "cwd")
            except OSError:
                pass
            try:
                exe = os.readlink(entry / "exe")
            except OSError:
                pass
            fd_dir = entry / "fd"
            try:
                for fd in fd_dir.iterdir():
                    try:
                        target = os.readlink(fd)
                        if target.lower().endswith(".jar") and target not in open_jars:
                            open_jars.append(target)
                    except OSError:
                        pass
            except OSError:
                pass

            found.append(
                ProcessSummary(
                    pid=pid,
                    name=exe_name,
                    cmdline=args,
                    cwd=cwd,
                    exe=exe,
                    is_minecraft_jvm=True,
                    open_jars=open_jars,
                )
            )

        if denied > 0:
            st.metrics["permission_denied_pids"] = denied
        st.metrics["minecraft_process_count"] = len(found)
        return st, found

    def collect_platform_forensics(self) -> List[StageResult]:
        st_proc, procs = self.list_minecraft_processes()
        st_win = StageResult("windows_forensics", ScanStatus.UNSUPPORTED)
        st_win.add_diagnostic("unsupported_on_linux", "info", "Windows Prefetch/Registry/USN/ETW checks are unsupported on Linux")
        st_proc.metrics["matched_processes"] = len(procs)
        return [st_proc, st_win]
