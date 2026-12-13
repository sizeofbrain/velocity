import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from velocity_cli import main as cli_main
from velocity_core import ScanStatus, VelocityConfig
from velocity_core.fingerprints import FingerprintDatabase
from velocity_core.pipelines import FlashPipeline, LivePipeline, ProPipeline


def _make_class_bytes(strings):
    out = bytearray(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d")
    out.extend(struct.pack(">H", len(strings) + 1))
    for s in strings:
        raw = s.encode("utf-8")
        out.append(1)
        out.extend(struct.pack(">H", len(raw)))
        out.extend(raw)
    return bytes(out)


class TestPhase2Pipelines(unittest.TestCase):
    def test_flash_pro_live_pipelines_offline(self):
        db = FingerprintDatabase(revision="test-rev")
        db_dir = Path(__file__).resolve().parents[1] / "fingerprint-database" / "fingerprints"
        loaded, errs = db.load_directory(db_dir)
        self.assertEqual(errs, [])
        self.assertGreaterEqual(loaded, 1)

        with tempfile.TemporaryDirectory() as td:
            clean_jar = os.path.join(td, "harmless.jar")
            with zipfile.ZipFile(clean_jar, "w") as z:
                z.writestr("fabric.mod.json", '{"id":"harmless_mod","name":"Harmless","version":"1.0.0"}')
                z.writestr("com/harmless/Main.class", _make_class_bytes(["com/harmless/Main", "hello_world"]))

            fixture_jar = os.path.join(td, "renamed_not_obvious.jar")
            with zipfile.ZipFile(fixture_jar, "w") as z:
                z.writestr("fabric.mod.json", '{"id":"random_mod","version":"1.0.0"}')
                z.writestr(
                    "org/velocity/fixture/synthetic/SyntheticClientMain.class",
                    _make_class_bytes(["VELOCITY_SYNTHETIC_FIXTURE_MARKER_A", "VELOCITY_SYNTHETIC_FIXTURE_MARKER_B"]),
                )
                z.writestr(
                    "org/velocity/fixture/synthetic/SyntheticModuleManager.class",
                    _make_class_bytes(["SyntheticModuleManager"]),
                )

            cfg = VelocityConfig()
            flash_report = FlashPipeline(config=cfg, database=db).run(targets=[td])
            self.assertEqual(flash_report.overall_status, ScanStatus.COMPLETED)
            self.assertFalse(flash_report.ml_enabled)
            self.assertEqual(len(flash_report.matches), 2)
            self.assertIn("Velocity Forensic Report", flash_report.to_html())
            parsed_json = json.loads(flash_report.to_json())
            self.assertEqual(parsed_json["mode"], "flash")

            pro_report = ProPipeline(config=cfg, database=db, run_decompiler=False).run(targets=[td])
            self.assertEqual(pro_report.mode, "pro")
            self.assertEqual(len(pro_report.matches), 2)

            live_report = LivePipeline(config=cfg, database=db).run(targets=[clean_jar])
            self.assertEqual(live_report.mode, "live")
            self.assertEqual(len(live_report.matches), 1)

    def test_cli_flash_writes_json_and_html(self):
        with tempfile.TemporaryDirectory() as td:
            jar_path = os.path.join(td, "cli_test.jar")
            with zipfile.ZipFile(jar_path, "w") as z:
                z.writestr("com/example/App.class", _make_class_bytes(["hello"]))
            json_out = os.path.join(td, "report.json")
            html_out = os.path.join(td, "report.html")
            rc = cli_main(["flash", jar_path, "--json-out", json_out, "--html-out", html_out])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(json_out))
            self.assertTrue(os.path.isfile(html_out))


if __name__ == "__main__":
    unittest.main()
