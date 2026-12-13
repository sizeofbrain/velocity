import ctypes
import os
from typing import List, Tuple

from ..paths import decode_userassist_name
from ..status import Diagnostic, ScanStatus, StageResult
from .base import CapabilityDeclaration, PlatformAdapter, PlatformCapabilityReport, ProcessSummary


class WindowsPlatformAdapter(PlatformAdapter):
    platform_name = "windows"

    def is_elevated(self) -> bool:
        if os.name != "nt":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def capability_report(self) -> PlatformCapabilityReport:
        on_win = os.name == "nt"
        admin = self.is_elevated()
        caps = [
            CapabilityDeclaration(
                "ntfs_ads_zone_identifier",
                supported=on_win,
                requires_admin=False,
                status=ScanStatus.COMPLETED if on_win else ScanStatus.UNSUPPORTED,
                notes="Reads Zone.Identifier NTFS Alternate Data Stream (informational only; forgeable).",
            ),
            CapabilityDeclaration(
                "registry_run_and_userassist",
                supported=on_win,
                requires_admin=False,
                status=ScanStatus.COMPLETED if on_win else ScanStatus.UNSUPPORTED,
                notes="Read-only HKCU/HKLM Run keys and ROT-13 UserAssist history.",
            ),
            CapabilityDeclaration(
                "prefetch_and_bam",
                supported=on_win,
                requires_admin=True,
                status=(
                    ScanStatus.COMPLETED
                    if (on_win and admin)
                    else (ScanStatus.INSUFFICIENT_PERMISSIONS if on_win else ScanStatus.UNSUPPORTED)
                ),
                notes="Requires Administrator to read C:\\Windows\\Prefetch and BAM registry state.",
            ),
            CapabilityDeclaration(
                "ntfs_usn_journal_and_mft",
                supported=on_win,
                requires_admin=True,
                status=(
                    ScanStatus.UNAVAILABLE
                    if (on_win and admin)
                    else (ScanStatus.INSUFFICIENT_PERMISSIONS if on_win else ScanStatus.UNSUPPORTED)
                ),
                notes="Read-only USN/MFT inspection requires Administrator and volume handle support.",
            ),
            CapabilityDeclaration(
                "etw_and_memory_region_inspection",
                supported=on_win,
                requires_admin=True,
                status=(
                    ScanStatus.UNAVAILABLE
                    if (on_win and admin)
                    else (ScanStatus.INSUFFICIENT_PERMISSIONS if on_win else ScanStatus.UNSUPPORTED)
                ),
                notes="Read-only ETW trace session and VirtualQueryEx private-executable region classification require Administrator.",
            ),
        ]
        return PlatformCapabilityReport(platform_name=self.platform_name, is_elevated=admin, capabilities=caps)

    def list_minecraft_processes(self) -> Tuple[StageResult, List[ProcessSummary]]:
        if os.name != "nt":
            st = StageResult("windows_process_inventory", ScanStatus.UNSUPPORTED)
            st.add_diagnostic("not_windows", "info", "Windows process adapter is unsupported on non-Windows hosts")
            return st, []
        try:
            import psutil
        except ImportError:
            st = StageResult("windows_process_inventory", ScanStatus.UNAVAILABLE)
            st.add_diagnostic("psutil_missing", "warning", "psutil is not installed")
            return st, []

        procs: List[ProcessSummary] = []
        st = StageResult("windows_process_inventory", ScanStatus.COMPLETED)
        for proc in psutil.process_iter(["pid", "name", "cmdline", "exe", "cwd"]):
            try:
                name = (proc.info.get("name") or "").lower()
                if name not in ("javaw.exe", "java.exe", "minecraft.exe"):
                    continue
                cmd = proc.info.get("cmdline") or []
                joined = " ".join(cmd).lower()
                is_mc = any(m in joined for m in ("net.minecraft", "--gamedir", "fabric", "forge", "lunarclient"))
                if not is_mc and name != "minecraft.exe":
                    continue
                procs.append(
                    ProcessSummary(
                        pid=int(proc.info["pid"]),
                        name=proc.info.get("name") or "",
                        cmdline=cmd,
                        cwd=proc.info.get("cwd"),
                        exe=proc.info.get("exe"),
                        is_minecraft_jvm=True,
                    )
                )
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                st.status = ScanStatus.PARTIALLY_COMPLETED
                st.add_diagnostic("process_access_denied", "warning", "One or more processes could not be inspected")
        st.metrics["minecraft_process_count"] = len(procs)
        return st, procs

    def read_zone_identifier(self, file_path: str) -> Tuple[ScanStatus, str]:
        if os.name != "nt":
            return ScanStatus.UNSUPPORTED, ""
        ads_path = f"{file_path}:Zone.Identifier"
        try:
            with open(ads_path, "r", encoding="utf-8", errors="replace") as fh:
                return ScanStatus.COMPLETED, fh.read()
        except FileNotFoundError:
            return ScanStatus.UNAVAILABLE, ""
        except PermissionError:
            return ScanStatus.INSUFFICIENT_PERMISSIONS, ""
        except OSError:
            return ScanStatus.FAILED, ""

    def collect_platform_forensics(self) -> List[StageResult]:
        if os.name != "nt":
            st = StageResult("windows_forensics", ScanStatus.UNSUPPORTED)
            st.add_diagnostic("not_windows", "info", "Windows forensic stages do not run on non-Windows OS")
            return [st]

        stages: List[StageResult] = []
        admin = self.is_elevated()

        pf_stage = StageResult("windows_prefetch", ScanStatus.COMPLETED if admin else ScanStatus.INSUFFICIENT_PERMISSIONS)
        if not admin:
            pf_stage.add_diagnostic("admin_required", "warning", "Reading C:\\Windows\\Prefetch requires Administrator")
        else:
            pf_dir = r"C:\Windows\Prefetch"
            if os.path.isdir(pf_dir):
                try:
                    entries = [f for f in os.listdir(pf_dir) if f.lower().endswith(".pf")]
                    pf_stage.metrics["prefetch_file_count"] = len(entries)
                except PermissionError:
                    pf_stage.status = ScanStatus.INSUFFICIENT_PERMISSIONS
                    pf_stage.add_diagnostic("prefetch_denied", "warning", "Permission denied reading Prefetch")
            else:
                pf_stage.status = ScanStatus.UNAVAILABLE
        stages.append(pf_stage)

        ua_stage = StageResult("windows_userassist", ScanStatus.COMPLETED)
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
            )
            decoded_count = 0
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(key, idx)
                    idx += 1
                    try:
                        ckey = winreg.OpenKey(key, sub + r"\Count")
                        j = 0
                        while True:
                            try:
                                vname, _, _ = winreg.EnumValue(ckey, j)
                                j += 1
                                _ = decode_userassist_name(vname)
                                decoded_count += 1
                            except OSError:
                                break
                        winreg.CloseKey(ckey)
                    except OSError:
                        pass
                except OSError:
                    break
            winreg.CloseKey(key)
            ua_stage.metrics["userassist_entries_decoded"] = decoded_count
        except Exception as exc:
            ua_stage.status = ScanStatus.FAILED
            ua_stage.add_diagnostic("userassist_error", "warning", str(exc), exception_type=type(exc).__name__)
        stages.append(ua_stage)

        for name, desc in (
            ("windows_usn_journal", "NTFS USN Journal reader requires elevated DeviceIoControl integration"),
            ("windows_etw_monitor", "ETW session collection requires elevated trace controller"),
        ):
            s = StageResult(name, ScanStatus.UNAVAILABLE if admin else ScanStatus.INSUFFICIENT_PERMISSIONS)
            s.add_diagnostic(f"{name}_unavailable", "info", desc)
            stages.append(s)

        return stages
