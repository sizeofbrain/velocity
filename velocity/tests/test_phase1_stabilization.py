import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from velocity_core import (
    ArchiveLimits,
    SafeArchiveReader,
    ScanStatus,
    VelocityConfig,
    VelocityMLConfig,
    decode_userassist_name,
    escape_html,
    fold_lower,
    fold_text,
    safe_open_path,
    validate_archive_entry_path,
)


class TestPhase1Stabilization(unittest.TestCase):
    def test_scan_status_distinguishes_all_seven_states(self):
        expected = {
            "completed",
            "partially_completed",
            "unsupported",
            "unavailable",
            "insufficient_permissions",
            "failed",
            "skipped_by_config",
        }
        self.assertEqual({s.value for s in ScanStatus}, expected)
        self.assertTrue(ScanStatus.COMPLETED.is_clean_complete())
        self.assertFalse(ScanStatus.UNAVAILABLE.is_clean_complete())
        self.assertFalse(ScanStatus.INSUFFICIENT_PERMISSIONS.is_clean_complete())
        self.assertFalse(ScanStatus.PARTIALLY_COMPLETED.is_clean_complete())

    def test_ml_config_disabled_by_default_and_validated(self):
        cfg = VelocityConfig()
        cfg.validate()
        self.assertFalse(cfg.velocity_ml.enabled)
        self.assertTrue(cfg.velocity_ml.beta)
        self.assertFalse(cfg.velocity_ml.allow_training)
        self.assertFalse(cfg.velocity_ml.allow_model_updates)
        self.assertFalse(cfg.velocity_ml.allow_network)
        self.assertFalse(cfg.scanner.allow_network)
        self.assertFalse(cfg.scanner.allow_auto_mutation)

        bad = VelocityMLConfig(model_profile="invalid_profile")
        with self.assertRaises(ValueError):
            bad.validate()

    def test_safe_open_path_windows_no_recursion(self):
        fake_startfile = mock.Mock()
        with mock.patch("velocity_core.paths.os.name", "nt"), mock.patch.object(
            os, "startfile", fake_startfile, create=True
        ):
            ok, err = safe_open_path("C:\\Temp\\sample.json")
            self.assertTrue(ok)
            self.assertIsNone(err)
            fake_startfile.assert_called_once_with("C:\\Temp\\sample.json")

    def test_userassist_rot13_decoding(self):
        encoded = "P:\\Hfref\\Grfg\\Qrfxgbc\\xvyynhen.rkr"
        self.assertEqual(
            decode_userassist_name(encoded),
            "C:\\Users\\Test\\Desktop\\killaura.exe",
        )

    def test_html_escape_prevents_attribute_and_tag_injection(self):
        payload = '<script>alert("xss")</script>&\'test\''
        escaped = escape_html(payload)
        self.assertNotIn("<script>", escaped)
        self.assertIn("&lt;script&gt;", escaped)
        self.assertIn("&quot;xss&quot;", escaped)
        self.assertIn("&amp;", escaped)
        self.assertIn("&#x27;", escaped)

    def test_text_fold_handles_fullwidth_and_homoglyphs(self):
        self.assertEqual(fold_text("\uff21\uff55\uff54\uff4f\uff23\uff52\uff59\uff53\uff54\uff41\uff4c"), "AutoCrystal")
        self.assertEqual(fold_lower("K\u0456ll\u0410ur\u0430\u200b"), "killaura")

    def test_validate_archive_entry_path_blocks_traversal(self):
        self.assertEqual(validate_archive_entry_path("com/example/Main.class"), (True, None))
        self.assertFalse(validate_archive_entry_path("../../etc/passwd")[0])
        self.assertFalse(validate_archive_entry_path("/abs/path.class")[0])
        self.assertFalse(validate_archive_entry_path("C:\\windows\\evil.dll")[0])
        self.assertFalse(validate_archive_entry_path("bad\x00name.class")[0])

    def test_safe_archive_reader_clean_and_nested_jar(self):
        with tempfile.TemporaryDirectory() as td:
            jar_path = os.path.join(td, "clean_with_nested.jar")
            nested_buf = io.BytesIO()
            with zipfile.ZipFile(nested_buf, "w") as nz:
                nz.writestr("inner/Helper.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x01")
            with zipfile.ZipFile(jar_path, "w") as z:
                z.writestr("fabric.mod.json", '{"id":"example","version":"1.0.0"}')
                z.writestr("com/example/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x01")
                z.writestr("META-INF/jars/nested.jar", nested_buf.getvalue())

            reader = SafeArchiveReader()
            res = reader.inspect(jar_path)
            self.assertEqual(res.status, ScanStatus.COMPLETED)
            self.assertEqual(res.nested_archives, ["META-INF/jars/nested.jar"])
            paths = [e.path for e in res.entries]
            self.assertIn("META-INF/jars/nested.jar!/inner/Helper.class", paths)

    def test_safe_archive_reader_detects_disguised_class_and_traversal_and_duplicates(self):
        with tempfile.TemporaryDirectory() as td:
            jar_path = os.path.join(td, "anomalies.jar")
            with zipfile.ZipFile(jar_path, "w") as z:
                z.writestr("assets/icon.png", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x01")
                z.writestr("../escape.class", b"evil")
                z.writestr("dup.txt", b"copy1")
                z.writestr("dup.txt", b"copy2")

            reader = SafeArchiveReader()
            res = reader.inspect(jar_path)
            codes = {d.code for d in res.diagnostics}
            self.assertIn("disguised_class", codes)
            self.assertIn("unsafe_entry_path", codes)
            self.assertIn("duplicate_entry", codes)
            self.assertEqual(res.traversal_entries, ["../escape.class"])
            self.assertEqual(res.duplicate_entries, ["dup.txt"])

    def test_safe_archive_reader_zip_bomb_protection(self):
        with tempfile.TemporaryDirectory() as td:
            bomb_path = os.path.join(td, "bomb.jar")
            with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))

            limits = ArchiveLimits(
                max_entry_bytes=512 * 1024,
                max_total_uncompressed_bytes=1024 * 1024,
            )
            reader = SafeArchiveReader(limits=limits)
            res = reader.inspect(bomb_path)
            self.assertEqual(res.status, ScanStatus.PARTIALLY_COMPLETED)
            self.assertIn("zeros.bin", res.oversized_entries)

    def test_safe_archive_reader_malformed_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            bad_path = os.path.join(td, "corrupt.jar")
            with open(bad_path, "wb") as f:
                f.write(b"not a zip archive at all")

            reader = SafeArchiveReader()
            res_bad = reader.inspect(bad_path)
            self.assertEqual(res_bad.status, ScanStatus.FAILED)

            res_missing = reader.inspect(os.path.join(td, "does_not_exist.jar"))
            self.assertEqual(res_missing.status, ScanStatus.UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
