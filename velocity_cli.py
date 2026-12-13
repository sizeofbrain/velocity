import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from velocity_core import VelocityConfig
from velocity_core.decompiler import DecompilerConfig
from velocity_core.discovery import discover_minecraft_instances
from velocity_core.fingerprints import FingerprintDatabase
from velocity_core.hashing import ContentHashCache
from velocity_core.pipelines import FlashPipeline, LivePipeline, ProPipeline
from velocity_core.platforms import get_platform_adapter

VELOCITY_VERSION = "2.0.0"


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


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="velocity", description="Velocity Minecraft Forensic Scanner")
    parser.add_argument("--version", action="version", version=f"velocity {VELOCITY_VERSION}")
    parser.add_argument("mode", choices=("flash", "pro", "live", "discover", "capabilities"))
    parser.add_argument("targets", nargs="*", help="Optional files or directories to scan")
    parser.add_argument("--db", dest="db_dir", default=None, help="Fingerprint database directory")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Write JSON report to file")
    parser.add_argument("--html-out", dest="html_out", default=None, help="Write HTML report to file")
    parser.add_argument("--asm-jar", dest="asm_jar", default=None, help="Path to velocity-bytecode-analyzer JAR")
    parser.add_argument("--decompile", action="store_true", help="Enable decompiler stage in /pro")
    parser.add_argument("--enable-ml-beta", action="store_true", help="Explicitly opt into Velocity ML Beta")
    args = parser.parse_args(argv)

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

    default_asm = _resource_root() / "java_analyzer" / "build" / "velocity-bytecode-analyzer-2.0.0.jar"
    asm_jar = args.asm_jar or (str(default_asm) if default_asm.is_file() else None)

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
    sys.exit(main())
