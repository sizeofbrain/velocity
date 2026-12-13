from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sys
from typing import Dict, List, Optional, Tuple

from ..status import Diagnostic, ScanStatus


@dataclass
class DiscoveredInstance:
    launcher: str
    instance_path: str
    minecraft_version: Optional[str] = None
    loader: Optional[str] = None
    mods_dir: Optional[str] = None
    config_dir: Optional[str] = None
    logs_dir: Optional[str] = None
    mod_jars: List[str] = field(default_factory=list)
    confidence: float = 0.5
    renamed_instance: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "launcher": self.launcher,
            "instance_path": self.instance_path,
            "minecraft_version": self.minecraft_version,
            "loader": self.loader,
            "mods_dir": self.mods_dir,
            "config_dir": self.config_dir,
            "logs_dir": self.logs_dir,
            "mod_count": len(self.mod_jars),
            "confidence": round(self.confidence, 2),
            "renamed_instance": self.renamed_instance,
        }


@dataclass
class DiscoveryReport:
    status: ScanStatus
    instances: List[DiscoveredInstance] = field(default_factory=list)
    inaccessible_paths: List[str] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)


def _default_launcher_roots() -> List[Tuple[str, Path, bool]]:
    home = Path.home()
    roots: List[Tuple[str, Path, bool]] = []
    if os.name == "nt":
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        roots.extend([
            ("Official", appdata / ".minecraft", False),
            ("PrismLauncher", appdata / "PrismLauncher" / "instances", True),
            ("MultiMC", appdata / "MultiMC" / "instances", True),
            ("ModrinthApp", appdata / "ModrinthApp" / "profiles", True),
            ("ModrinthLegacy", appdata / "com.modrinth.theseus" / "profiles", True),
            ("Feather", appdata / ".feather", False),
            ("Lunar", home / ".lunarclient" / "profiles", True),
        ])
    elif sys.platform == "darwin":
        support = home / "Library" / "Application Support"
        roots.extend([
            ("Official", support / "minecraft", False),
            ("PrismLauncher", support / "PrismLauncher" / "instances", True),
            ("MultiMC", support / "MultiMC" / "instances", True),
            ("ModrinthApp", support / "ModrinthApp" / "profiles", True),
            ("Lunar", home / ".lunarclient" / "profiles", True),
        ])
    else:
        data_home = Path(os.environ.get("XDG_DATA_HOME", str(home / ".local" / "share")))
        roots.extend([
            ("Official", home / ".minecraft", False),
            ("PrismLauncher", data_home / "PrismLauncher" / "instances", True),
            ("MultiMC", data_home / "multimc" / "instances", True),
            ("ModrinthApp", Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config"))) / "ModrinthApp" / "profiles", True),
            ("Lunar", home / ".lunarclient" / "profiles", True),
        ])
    return roots


def _inspect_instance_dir(launcher: str, inst_dir: Path, renamed: bool = False) -> Optional[DiscoveredInstance]:
    game_dir = inst_dir
    for sub in (".minecraft", "minecraft", "game"):
        cand = inst_dir / sub
        if cand.is_dir():
            game_dir = cand
            break

    markers = 0
    mods_dir = game_dir / "mods"
    config_dir = game_dir / "config"
    logs_dir = game_dir / "logs"
    versions_dir = game_dir / "versions"
    options_txt = game_dir / "options.txt"

    if mods_dir.is_dir():
        markers += 2
    if config_dir.is_dir():
        markers += 1
    if logs_dir.is_dir():
        markers += 1
    if versions_dir.is_dir():
        markers += 1
    if options_txt.is_file():
        markers += 1

    mc_version: Optional[str] = None
    loader: Optional[str] = None

    mmc_pack = inst_dir / "mmc-pack.json"
    if mmc_pack.is_file():
        markers += 2
        try:
            pack = json.loads(mmc_pack.read_text(encoding="utf-8"))
            for comp in pack.get("components", []):
                uid = str(comp.get("uid", ""))
                if uid == "net.minecraft":
                    mc_version = comp.get("version")
                elif "fabric" in uid:
                    loader = "fabric"
                elif "neoforge" in uid:
                    loader = "neoforge"
                elif "forge" in uid:
                    loader = "forge"
                elif "quilt" in uid:
                    loader = "quilt"
        except (OSError, ValueError):
            pass

    profile_json = inst_dir / "profile.json"
    if profile_json.is_file():
        markers += 2
        try:
            prof = json.loads(profile_json.read_text(encoding="utf-8"))
            mc_version = mc_version or prof.get("game_version")
            loader = loader or prof.get("loader")
        except (OSError, ValueError):
            pass

    if markers < 2:
        return None

    mod_jars: List[str] = []
    if mods_dir.is_dir():
        try:
            mod_jars = sorted(
                str(p) for p in mods_dir.iterdir()
                if p.is_file() and p.suffix.lower() in (".jar", ".zip")
            )
        except OSError:
            pass

    confidence = min(1.0, 0.35 + markers * 0.12)
    return DiscoveredInstance(
        launcher=launcher,
        instance_path=str(game_dir),
        minecraft_version=mc_version,
        loader=loader,
        mods_dir=str(mods_dir) if mods_dir.is_dir() else None,
        config_dir=str(config_dir) if config_dir.is_dir() else None,
        logs_dir=str(logs_dir) if logs_dir.is_dir() else None,
        mod_jars=mod_jars,
        confidence=confidence,
        renamed_instance=renamed,
    )


def discover_minecraft_instances(extra_roots: Optional[List[str]] = None) -> DiscoveryReport:
    report = DiscoveryReport(status=ScanStatus.COMPLETED)
    seen_paths = set()

    def _add(inst: Optional[DiscoveredInstance]) -> None:
        if inst is None:
            return
        norm = os.path.normcase(os.path.abspath(inst.instance_path))
        if norm not in seen_paths:
            seen_paths.add(norm)
            report.instances.append(inst)

    for launcher, root, multi in _default_launcher_roots():
        if not root.exists():
            continue
        try:
            if multi:
                for child in sorted(root.iterdir()):
                    if child.is_dir():
                        _add(_inspect_instance_dir(launcher, child, renamed=False))
            else:
                _add(_inspect_instance_dir(launcher, root, renamed=False))
        except PermissionError:
            report.inaccessible_paths.append(str(root))
            report.diagnostics.append(
                Diagnostic("discovery_permission_denied", "warning", f"Cannot access {root}", target=str(root))
            )
        except OSError as exc:
            report.diagnostics.append(Diagnostic("discovery_io_error", "warning", str(exc), target=str(root)))

    for raw_extra in extra_roots or []:
        p = Path(raw_extra)
        if not p.exists():
            report.inaccessible_paths.append(raw_extra)
            report.diagnostics.append(Diagnostic("extra_root_missing", "warning", "Specified root does not exist", target=raw_extra))
            continue
        direct = _inspect_instance_dir("Custom", p, renamed=(p.name.lower() not in (".minecraft", "minecraft")))
        if direct:
            _add(direct)
        else:
            try:
                for child in sorted(p.iterdir()):
                    if child.is_dir():
                        _add(_inspect_instance_dir("Custom", child, renamed=True))
            except PermissionError:
                report.inaccessible_paths.append(str(p))

    if report.inaccessible_paths:
        report.status = ScanStatus.PARTIALLY_COMPLETED
    return report
