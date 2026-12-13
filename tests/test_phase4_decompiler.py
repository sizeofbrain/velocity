import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from velocity_core import ScanStatus
from velocity_core.decompiler import DecompilerConfig, DecompilerEngine


class TestPhase4Decompiler(unittest.TestCase):
    def test_asm_analyzer_real_bytecode_and_cache(self):
        project_root = Path(__file__).resolve().parents[1]
        asm_jar = project_root / "java_analyzer" / "build" / "velocity-bytecode-analyzer-2.0.0.jar"
        self.assertTrue(asm_jar.is_file(), "Compiled OW2 ASM analyzer JAR must exist")
        self.assertIsNotNone(shutil.which("javac"), "javac required for Phase 4 bytecode fixture")

        with tempfile.TemporaryDirectory() as td:
            src_dir = Path(td) / "src" / "demo"
            src_dir.mkdir(parents=True)
            java_file = src_dir / "SampleMod.java"
            java_file.write_text(
                "package demo;\n"
                "public class SampleMod implements Runnable {\n"
                "    private int count = 1;\n"
                "    public void run() { System.out.println(count); }\n"
                "}\n",
                encoding="utf-8",
            )
            classes_dir = Path(td) / "classes"
            classes_dir.mkdir()
            subprocess.run(["javac", "-d", str(classes_dir), str(java_file)], check=True)

            jar_path = Path(td) / "sample_mod.jar"
            with zipfile.ZipFile(jar_path, "w") as z:
                z.write(classes_dir / "demo" / "SampleMod.class", "demo/SampleMod.class")

            cache_dir = Path(td) / "cache"
            engine = DecompilerEngine(
                config=DecompilerConfig(
                    engine="vineflower",
                    asm_jar_path=str(asm_jar),
                    cache_dir=str(cache_dir),
                )
            )
            res1 = engine.analyze(str(jar_path), run_decompiler=False)
            self.assertEqual(res1.status, ScanStatus.COMPLETED)
            self.assertEqual(res1.stage_statuses["asm_bytecode"], ScanStatus.COMPLETED.value)
            self.assertEqual(res1.stage_statuses["decompilation"], ScanStatus.SKIPPED_BY_CONFIG.value)
            self.assertEqual(res1.asm_data["class_count"], 1)
            self.assertEqual(res1.asm_data["classes"][0]["name"], "demo/SampleMod")
            self.assertIn("java/lang/Runnable", res1.asm_data["classes"][0]["interfaces"])

            res2 = engine.analyze(str(jar_path), run_decompiler=False)
            self.assertTrue(res2.from_cache)

            res_missing_dec = DecompilerEngine(
                config=DecompilerConfig(engine="cfr", asm_jar_path=str(asm_jar))
            ).analyze(str(jar_path), run_decompiler=True)
            self.assertEqual(res_missing_dec.status, ScanStatus.PARTIALLY_COMPLETED)
            self.assertEqual(res_missing_dec.stage_statuses["decompilation"], ScanStatus.UNAVAILABLE.value)

    def test_asm_reports_malformed_class_honestly(self):
        project_root = Path(__file__).resolve().parents[1]
        asm_jar = project_root / "java_analyzer" / "build" / "velocity-bytecode-analyzer-2.0.0.jar"
        with tempfile.TemporaryDirectory() as td:
            jar_path = Path(td) / "broken_class.jar"
            with zipfile.ZipFile(jar_path, "w") as z:
                z.writestr("bad/Corrupt.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\xff\xff")
            engine = DecompilerEngine(config=DecompilerConfig(asm_jar_path=str(asm_jar)))
            res = engine.analyze(str(jar_path), run_decompiler=False)
            self.assertEqual(res.status, ScanStatus.PARTIALLY_COMPLETED)
            self.assertEqual(res.stage_statuses["asm_bytecode"], ScanStatus.PARTIALLY_COMPLETED.value)
            self.assertTrue(len(res.asm_data["failed_classes"]) == 1)


if __name__ == "__main__":
    unittest.main()
