import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from velocity_core import ScanStatus, VelocityMLConfig
from velocity_core.ml_beta import (
    FEATURE_EXTRACTOR_VERSION,
    FeedbackRecord,
    FeedbackStore,
    VelocityMLRuntime,
    validate_family_split,
)


class TestPhase9MLBeta(unittest.TestCase):
    def test_ml_disabled_by_default_never_initializes(self):
        cfg = VelocityMLConfig()
        rt = VelocityMLRuntime(cfg)
        res = rt.predict({"entropy": 5.5})
        self.assertEqual(res.status, ScanStatus.SKIPPED_BY_CONFIG)
        self.assertFalse(rt.is_initialized)

    def test_ml_rejects_unvalidated_and_tampered_models(self):
        with tempfile.TemporaryDirectory() as td:
            model_file = Path(td) / "flash_model.bin"
            model_file.write_bytes(b"synthetic-model-bytes")
            meta_file = model_file.with_suffix(".meta.json")

            meta = {
                "model_id": "velocity-flash-test",
                "model_version": "0.1.0",
                "feature_extractor_version": FEATURE_EXTRACTOR_VERSION,
                "training_dataset_revision": "none",
                "training_date": "2026-12-13",
                "sha256": hashlib.sha256(model_file.read_bytes()).hexdigest(),
                "validated": False,
            }
            meta_file.write_text(json.dumps(meta), encoding="utf-8")

            cfg = VelocityMLConfig(enabled=True, model_path=str(model_file))
            rt = VelocityMLRuntime(cfg)
            res_unval = rt.validate_model_artifact(str(model_file))
            self.assertEqual(res_unval.status, ScanStatus.UNAVAILABLE)
            self.assertFalse(rt.is_initialized)

            meta["validated"] = True
            meta["sha256"] = "0" * 64
            meta_file.write_text(json.dumps(meta), encoding="utf-8")
            res_bad_sha = rt.validate_model_artifact(str(model_file))
            self.assertEqual(res_bad_sha.status, ScanStatus.FAILED)

    def test_feedback_conflict_and_family_leakage_detection(self):
        with tempfile.TemporaryDirectory() as td:
            store = FeedbackStore(Path(td) / "feedback.json")
            r1 = FeedbackRecord(sha256="a" * 64, label="confirmed_match", label_source="analyst", client_family="FamilyA")
            r2 = FeedbackRecord(sha256="a" * 64, label="false_positive", label_source="analyst", client_family="FamilyA")
            ok1, _ = store.add(r1)
            ok2, msg2 = store.add(r2)
            self.assertTrue(ok1)
            self.assertFalse(ok2)
            self.assertIn("Conflicting label", msg2)

            r_train = FeedbackRecord(sha256="b" * 64, label="confirmed_match", label_source="analyst", client_family="FamilyA")
            r_test_leak = FeedbackRecord(sha256="c" * 64, label="confirmed_match", label_source="analyst", client_family="FamilyA")
            r_test_clean = FeedbackRecord(sha256="d" * 64, label="confirmed_match", label_source="analyst", client_family="FamilyB")

            ok_leak, errs_leak = validate_family_split([r_train], [r_test_leak])
            self.assertFalse(ok_leak)
            self.assertIn("family_leakage:familya", errs_leak)

            ok_clean, errs_clean = validate_family_split([r_train], [r_test_clean])
            self.assertTrue(ok_clean)
            self.assertEqual(errs_clean, [])


if __name__ == "__main__":
    unittest.main()
