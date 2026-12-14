import argparse
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import webbrowser
from typing import List, Optional

from velocity_core import ScanStatus, VelocityConfig
from velocity_core.decompiler import DecompilerConfig
from velocity_core.discovery import discover_minecraft_instances
from velocity_core.fingerprints import FingerprintDatabase
from velocity_core.hashing import ContentHashCache
from velocity_core.pipelines import FlashPipeline, LivePipeline, ProPipeline
from velocity_core.platforms import get_platform_adapter

VELOCITY_VERSION = "2.0.0"

RST = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
ITALIC = "\033[3m"
CY = "\033[96m"
GN = "\033[92m"
YL = "\033[93m"
RD = "\033[91m"
MG = "\033[95m"
WH = "\033[97m"
GR = "\033[90m"

ASCII_LOGO = [
    "  ██╗   ██╗███████╗██╗      ██████╗  ██████╗██╗████████╗██╗   ██╗",
    "  ██║   ██║██╔════╝██║     ██╔═══██╗██╔════╝██║╚══██╔══╝╚██╗ ██╔╝",
    "  ██║   ██║█████╗  ██║     ██║   ██║██║     ██║   ██║    ╚████╔╝ ",
    "  ╚██╗ ██╔╝██╔══╝  ██║     ██║   ██║██║     ██║   ██║     ╚██╔╝  ",
    "   ╚████╔╝ ███████╗███████╗╚██████╔╝╚██████╗██║   ██║      ██║   ",
    "    ╚═══╝  ╚══════╝╚══════╝ ╚═════╝  ╚═════╝╚═╝   ╚═╝      ╚═╝   ",
]
LOGO_GRADIENT = [55, 93, 129, 165, 135, 99]


def _enable_console_ansi() -> None:
    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32
            out_handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(out_handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(out_handle, mode.value | 0x0004)
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _resource_root() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent


def _load_db(db_dir: Optional[str]) -> FingerprintDatabase:
    db = FingerprintDatabase(revision="local-2.0")
    path = Path(db_dir) if db_dir else (_resource_root() / "fingerprint-database" / "fingerprints")
    if path.is_dir():
        db.load_directory(path)
    return db


def _default_asm_jar(explicit: Optional[str] = None) -> Optional[str]:
    if explicit:
        return explicit
    candidate = _resource_root() / "java_analyzer" / "build" / "velocity-bytecode-analyzer-2.0.0.jar"
    return str(candidate) if candidate.is_file() else None


def _color(code: str, text: str) -> str:
    return f"{code}{text}{RST}"


def _g256(shade: int, text: str) -> str:
    return f"\033[38;5;{shade}m{text}{RST}"


def _print_banner(db: FingerprintDatabase, cfg: VelocityConfig, focus_paths: List[str]) -> None:
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")
    try:
        term_width = shutil.get_terminal_size(fallback=(80, 24)).columns
    except Exception:
        term_width = 80
    width = max(len(line) for line in ASCII_LOGO)
    pad = max(0, (term_width - width) // 2)
    indent = " " * pad
    print()
    for line, shade in zip(ASCII_LOGO, LOGO_GRADIENT):
        print(indent + ITALIC + _g256(shade, line))
    print(indent + _color(GR, "‾" * width))
    print()
    cap = get_platform_adapter().capability_report()
    print(
        _color(GR, "[")
        + _color(CY, ">")
        + _color(GR, "] ")
        + _color(WH + BOLD, f"Velocity {VELOCITY_VERSION} ready.")
        + _color(GR, "  /help for commands  ·  Ctrl+C = cancel  ·  /exit to quit")
    )
    if not cap.is_elevated:
        role_label = "Not Administrator" if os.name == "nt" else "Not root"
        print(
            _color(GR, "[")
            + _color(YL, "!")
            + _color(GR, "] ")
            + _color(YL, f"{role_label} — elevated OS forensic collectors will report insufficient_permissions")
        )
    asm_ok = "ASM ready" if _default_asm_jar() else "ASM unavailable (Python fallback)"
    ml_state = "ENABLED" if cfg.velocity_ml.enabled else "disabled"
    print(
        _color(GR, "[")
        + _color(CY, "i")
        + _color(GR, "] ")
        + _color(WH, f"Platform: {cap.platform_name}")
        + _color(GR, f"  ·  DB: {db.revision} ({len(db.records)} records)")
        + _color(GR, f"  ·  {asm_ok}  ·  ML Beta: {ml_state}")
    )
    if focus_paths:
        print(_color(GR, "[") + _color(CY, "i") + _color(GR, "] ") + _color(WH, "Focus paths: ") + _color(CY, ", ".join(focus_paths)))
    print()


def _print_help() -> None:
    cmds = [
        ("/flash [path ...]", "Fast deterministic hash, archive & fingerprint scan"),
        ("/pro [path ...]", "Deep OW2 ASM bytecode scan (add --decompile for Vineflower/CFR)"),
        ("/live", "Live process, JVM & platform forensic collector scan"),
        ("/discover [path ...]", "Discover Minecraft launchers & renamed instances"),
        ("/capabilities", "Show OS platform capability honesty matrix"),
        ("/path [add|remove|list|clear]", "Manage default target paths for /flash and /pro"),
        ("/ml [on|off|status]", "Show or toggle optional Velocity ML Beta"),
        ("/report [open]", "List saved JSON/HTML reports or open latest HTML report"),
        ("/clear", "Clear screen and reprint Velocity banner"),
        ("/help", "Show this command reference"),
        ("/exit", "Exit Velocity"),
    ]
    mw = max(len(x[0]) for x in cmds) + 2
    print()
    for name, desc in cmds:
        print(_color(CY + BOLD, f"  {name:<{mw}}") + _color(GR, "  ·  ") + _color(WH, desc))
    print()


def _print_status_badge(status: ScanStatus) -> str:
    if status == ScanStatus.COMPLETED:
        return _color(GN + BOLD, status.value)
    if status in (ScanStatus.PARTIALLY_COMPLETED, ScanStatus.INSUFFICIENT_PERMISSIONS, ScanStatus.SKIPPED_BY_CONFIG):
        return _color(YL + BOLD, status.value)
    if status in (ScanStatus.UNSUPPORTED, ScanStatus.UNAVAILABLE):
        return _color(GR, status.value)
    return _color(RD + BOLD, status.value)


def _save_and_print_report(report, reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = reports_dir / f"velocity_{report.mode}_{ts}.json"
    html_path = reports_dir / f"velocity_{report.mode}_{ts}.html"
    json_path.write_text(report.to_json(), encoding="utf-8")
    html_path.write_text(report.to_html(), encoding="utf-8")

    counts = report.summary_counts()
    print()
    print(
        _color(CY + BOLD, f"  [{report.mode.upper()}] ")
        + _color(WH, "Overall status: ")
        + _print_status_badge(report.overall_status)
        + _color(GR, f"  ·  Platform: {report.platform_name}  ·  DB: {report.database_revision}")
    )
    print(
        _color(GR, "  Matches: ")
        + _color(RD + BOLD if counts["exact_matches"] else GN, f"exact={counts['exact_matches']}")
        + _color(GR, "  ")
        + _color(RD if counts["strong_structural_matches"] else GN, f"structural={counts['strong_structural_matches']}")
        + _color(GR, "  ")
        + _color(YL if counts["modified_derivative_matches"] else GN, f"derivative={counts['modified_derivative_matches']}")
        + _color(GR, "  ")
        + _color(YL if counts["suspicious_unknown"] else GN, f"suspicious={counts['suspicious_unknown']}")
        + _color(GR, f"  clean={counts['no_known_match']}  inconclusive={counts['inconclusive']}")
    )
    for stage in report.stages:
        print(_color(GR, f"    stage {stage.name:<28} ") + _print_status_badge(stage.status) + _color(GR, f"  {stage.message}"))
    for finding in report.findings[:15]:
        cls = finding.classification.value if hasattr(finding.classification, "value") else str(finding.classification)
        col = RD if cls in ("exact_hash_match", "strong_structural_match") else (YL if cls in ("modified_derivative_match", "suspicious_unknown", "partial_family_match") else GN)
        print(_color(col, f"    [{cls}] ") + _color(WH, finding.target_path))
    if len(report.findings) > 15:
        print(_color(GR, f"    ... and {len(report.findings) - 15} more finding(s) in saved report"))
    print(_color(GR, f"  Saved JSON: {json_path}"))
    print(_color(GR, f"  Saved HTML: {html_path}"))
    print()


def run_repl(db_dir: Optional[str] = None, asm_jar: Optional[str] = None, enable_ml_beta: bool = False) -> int:
    _enable_console_ansi()
    cfg = VelocityConfig()
    if enable_ml_beta:
        cfg.velocity_ml.enabled = True
    cfg.validate()
    db = _load_db(db_dir)
    cache = ContentHashCache(Path(".velocity_cache") / "hashes.json")
    reports_dir = Path("velocity_reports")
    focus_paths: List[str] = []
    resolved_asm = _default_asm_jar(asm_jar)

    _print_banner(db, cfg, focus_paths)

    while True:
        try:
            raw = input(_color(GR, "  ") + _color(MG + BOLD, "velocity>") + _color(GR, " "))
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print(_color(GR, "\n  Ctrl+C — type /exit to quit\n"))
            continue

        line = raw.strip()
        if not line:
            continue
        try:
            tokens = shlex.split(line, posix=(os.name != "nt"))
        except ValueError:
            tokens = line.split()
        cmd = tokens[0].lower()
        rest = tokens[1:]

        try:
            if cmd in ("/exit", "/quit", "exit", "quit"):
                print(_color(GR, "  Goodbye.\n"))
                return 0
            if cmd in ("/help", "help", "?"):
                _print_help()
            elif cmd in ("/clear", "clear", "cls"):
                _print_banner(db, cfg, focus_paths)
            elif cmd in ("/capabilities", "capabilities"):
                cap = get_platform_adapter().capability_report()
                print()
                for c_item in cap.capabilities:
                    print(
                        _color(WH, f"  {c_item.name:<38} ")
                        + _print_status_badge(c_item.status)
                        + _color(GR, f"  {c_item.notes}")
                    )
                print()
            elif cmd in ("/discover", "discover"):
                roots = rest or focus_paths or None
                disc = discover_minecraft_instances(extra_roots=roots)
                print()
                print(_color(WH, "  Discovery status: ") + _print_status_badge(disc.status))
                for inst in disc.instances:
                    print(
                        _color(CY, f"    [{inst.launcher}] ")
                        + _color(WH, f"{inst.root_path}")
                        + _color(GR, f"  mc={inst.minecraft_version or '?'}  loader={inst.loader or '?'}  mods={len(inst.mod_jars)}")
                    )
                if not disc.instances:
                    print(_color(GR, "    No Minecraft instances detected in default/specified roots."))
                print()
            elif cmd in ("/path", "path"):
                if not rest or rest[0].lower() == "list":
                    print(_color(CY, f"  Focus paths: {focus_paths or 'none'}\n"))
                elif rest[0].lower() == "clear":
                    focus_paths.clear()
                    print(_color(GN, "  Cleared focus paths.\n"))
                elif rest[0].lower() == "remove" and len(rest) > 1:
                    target = " ".join(rest[1:])
                    focus_paths[:] = [p for p in focus_paths if p != target]
                    print(_color(GN, f"  Removed: {target}\n"))
                else:
                    target = " ".join(rest[1:]) if rest[0].lower() == "add" and len(rest) > 1 else " ".join(rest)
                    if target not in focus_paths:
                        focus_paths.append(target)
                    print(_color(GN, f"  Added focus path: {target}\n"))
            elif cmd in ("/ml", "ml"):
                sub = rest[0].lower() if rest else "status"
                if sub == "on":
                    cfg.velocity_ml.enabled = True
                    print(_color(YL, "  Velocity ML Beta enabled (advisory-only; requires validated local model artifact).\n"))
                elif sub == "off":
                    cfg.velocity_ml.enabled = False
                    print(_color(GN, "  Velocity ML Beta disabled.\n"))
                else:
                    state = "ENABLED" if cfg.velocity_ml.enabled else "disabled"
                    print(_color(CY, f"  Velocity ML Beta is currently {state}.\n"))
            elif cmd in ("/report", "report"):
                html_files = sorted(reports_dir.glob("*.html")) if reports_dir.is_dir() else []
                if not html_files:
                    print(_color(GR, "  No saved reports yet. Run /flash, /pro, or /live first.\n"))
                elif rest and rest[0].lower() == "open":
                    latest = html_files[-1].resolve()
                    webbrowser.open(latest.as_uri())
                    print(_color(GN, f"  Opened {latest}\n"))
                else:
                    for hf in html_files[-10:]:
                        print(_color(CY, f"  {hf}"))
                    print(_color(GR, "  Tip: run /report open to open the latest HTML report.\n"))
            elif cmd in ("/flash", "flash"):
                targets = rest or focus_paths or None
                pipe = FlashPipeline(config=cfg, database=db, hash_cache=cache)
                report = pipe.run(targets=targets)
                _save_and_print_report(report, reports_dir)
            elif cmd in ("/pro", "pro"):
                run_decomp = "--decompile" in rest
                targets = [t for t in rest if t != "--decompile"] or focus_paths or None
                pipe = ProPipeline(
                    config=cfg,
                    database=db,
                    hash_cache=cache,
                    decompiler_config=DecompilerConfig(asm_jar_path=resolved_asm),
                    run_decompiler=run_decomp,
                )
                report = pipe.run(targets=targets)
                _save_and_print_report(report, reports_dir)
            elif cmd in ("/live", "/livescan", "live"):
                pipe = LivePipeline(config=cfg, database=db, hash_cache=cache)
                report = pipe.run(targets=rest or None)
                _save_and_print_report(report, reports_dir)
            else:
                print(_color(YL, f"  Unknown command: {cmd}  — type /help for commands\n"))
        except KeyboardInterrupt:
            print(_color(YL + BOLD, "\n  Scan cancelled (Ctrl+C) — back at prompt.\n"))
        except Exception as exc:
            print(_color(RD, f"\n  Error: {exc}\n"))


def main(argv: Optional[List[str]] = None) -> int:
    _enable_console_ansi()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args:
        return run_repl()

    parser = argparse.ArgumentParser(prog="velocity", description="Velocity Minecraft Forensic Scanner")
    parser.add_argument("--version", action="version", version=f"velocity {VELOCITY_VERSION}")
    parser.add_argument("mode", nargs="?", choices=("flash", "pro", "live", "discover", "capabilities", "repl"))
    parser.add_argument("targets", nargs="*", help="Optional files or directories to scan")
    parser.add_argument("--db", dest="db_dir", default=None, help="Fingerprint database directory")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Write JSON report to file")
    parser.add_argument("--html-out", dest="html_out", default=None, help="Write HTML report to file")
    parser.add_argument("--asm-jar", dest="asm_jar", default=None, help="Path to velocity-bytecode-analyzer JAR")
    parser.add_argument("--decompile", action="store_true", help="Enable decompiler stage in /pro")
    parser.add_argument("--enable-ml-beta", action="store_true", help="Explicitly opt into Velocity ML Beta")
    args = parser.parse_args(raw_args)

    if args.mode is None or args.mode == "repl":
        return run_repl(db_dir=args.db_dir, asm_jar=args.asm_jar, enable_ml_beta=args.enable_ml_beta)

    if args.mode == "capabilities":
        cap = get_platform_adapter().capability_report()
        print(json.dumps(cap.to_dict(), indent=2))
        return 0

    if args.mode == "discover":
        disc = discover_minecraft_instances(extra_roots=args.targets or None)
        print(
            json.dumps(
                {
                    "status": disc.status.value,
                    "instances": [i.to_dict() for i in disc.instances],
                    "inaccessible_paths": disc.inaccessible_paths,
                },
                indent=2,
            )
        )
        return 0

    cfg = VelocityConfig()
    if args.enable_ml_beta:
        cfg.velocity_ml.enabled = True
    cfg.validate()

    db = _load_db(args.db_dir)
    cache = ContentHashCache(Path(".velocity_cache") / "hashes.json")
    asm_jar = _default_asm_jar(args.asm_jar)

    if args.mode == "flash":
        pipe = FlashPipeline(config=cfg, database=db, hash_cache=cache)
    elif args.mode == "pro":
        pipe = ProPipeline(
            config=cfg,
            database=db,
            hash_cache=cache,
            decompiler_config=DecompilerConfig(asm_jar_path=asm_jar),
            run_decompiler=args.decompile,
        )
    else:
        pipe = LivePipeline(config=cfg, database=db, hash_cache=cache)

    report = pipe.run(targets=args.targets or None)

    if args.json_out:
        Path(args.json_out).write_text(report.to_json(), encoding="utf-8")
    if args.html_out:
        Path(args.html_out).write_text(report.to_html(), encoding="utf-8")

    print(
        json.dumps(
            {
                "mode": report.mode,
                "overall_status": report.overall_status.value,
                "platform": report.platform_name,
                "ml_enabled": report.ml_enabled,
                "database_revision": report.database_revision,
                "summary": report.summary_counts(),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as fatal_exc:
        print(f"Fatal error: {fatal_exc}", file=sys.stderr)
        if os.name == "nt" and sys.stdin and sys.stdin.isatty():
            try:
                input("Press Enter to exit...")
            except Exception:
                pass
        sys.exit(1)
