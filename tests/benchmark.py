import importlib.util
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from velocity_core import VelocityConfig
from velocity_core.fingerprints import FingerprintDatabase
from velocity_core.hashing import ContentHashCache
from velocity_core.pipelines import FlashPipeline


def _class_bytes(idx):
    s = f"com/benchmark/SampleClass{idx}".encode("utf-8")
    return b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x02\x01" + struct.pack(">H", len(s)) + s


def main():
    with tempfile.TemporaryDirectory() as td:
        jars = []
        for i in range(10):
            jp = os.path.join(td, f"fixture_{i}.jar")
            with zipfile.ZipFile(jp, "w") as z:
                z.writestr("fabric.mod.json", f'{{"id":"bench_mod_{i}","version":"1.0.0"}}')
                for c in range(25):
                    z.writestr(f"com/benchmark/m{i}/C{c}.class", _class_bytes(c))
            jars.append(jp)

        spec = importlib.util.spec_from_file_location("legacy_velocity", ROOT / "legacy" / "velocity.py")
        legacy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(legacy)
        legacy.DATA_DIR = Path(td) / "legacy_data"
        legacy.DEFAULTS_DIR = legacy.DATA_DIR / "defaults"
        legacy.PRESETS_DIR = Path(td) / "legacy_presets"
        legacy.load_data()

        t0 = time.perf_counter()
        for jp in jars:
            legacy.analyze_jar(jp, paranoid=False)
        t_legacy = (time.perf_counter() - t0) * 1000.0

        db = FingerprintDatabase(revision="bench")
        db.load_directory(ROOT / "fingerprint-database" / "fingerprints")
        cache = ContentHashCache(Path(td) / "cache" / "hashes.json")
        pipe = FlashPipeline(config=VelocityConfig(), database=db, hash_cache=cache)

        t1 = time.perf_counter()
        pipe.run(targets=[td])
        t_flash_cold = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        pipe.run(targets=[td])
        t_flash_warm = (time.perf_counter() - t2) * 1000.0

        print(f"Fixtures: {len(jars)} synthetic JARs (25 classes each = 250 classes total)")
        print(f"Legacy velocity.py analyze_jar (with online Modrinth): {t_legacy:.2f} ms")
        print(f"Velocity 2.0 FlashPipeline (cold cache, offline):      {t_flash_cold:.2f} ms")
        print(f"Velocity 2.0 FlashPipeline (warm hash cache, offline): {t_flash_warm:.2f} ms")


if __name__ == "__main__":
    main()
