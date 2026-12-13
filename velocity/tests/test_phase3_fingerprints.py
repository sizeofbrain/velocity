import os
import struct
import tempfile
import unittest
import zipfile

from velocity_core.bytecode import extract_jar_features
from velocity_core.evidence import MatchClassification
from velocity_core.fingerprints import (
    FingerprintDatabase,
    FingerprintMatcher,
    validate_fingerprint_record,
)
from velocity_core.hashing import compute_file_hashes


def _class_bytes(strings):
    out = bytearray(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d")
    out.extend(struct.pack(">H", len(strings) + 1))
    for s in strings:
        raw = s.encode("utf-8")
        out.append(1)
        out.extend(struct.pack(">H", len(raw)))
        out.extend(raw)
    return bytes(out)


def _sample_record(sha256_list=None):
    return {
        "schema_version": "2.0",
        "fingerprint_id": "synthetic.test.alpha",
        "client_family": "SyntheticAlpha",
        "display_name": "Synthetic Alpha (Fixture)",
        "hashes": {"sha256": sha256_list or [], "sha1": [], "sha512": [], "blake3": []},
        "package_signatures": ["org/synthetic/alpha/"],
        "class_signatures": ["AlphaMain", "AlphaModules"],
        "string_signatures": ["SYNTHETIC_ALPHA_SIG_1", "SYNTHETIC_ALPHA_SIG_2"],
        "known_false_positives": ["sodium"],
        "severity": "info",
        "classification": "synthetic_fixture",
        "source": {"verification_status": "synthetic_fixture"},
        "fingerprint_revision": 1,
    }


class TestPhase3Fingerprints(unittest.TestCase):
    def test_schema_validation_accepts_valid_and_rejects_invalid(self):
        ok, errs = validate_fingerprint_record(_sample_record())
        self.assertTrue(ok)
        self.assertEqual(errs, [])

        bad = _sample_record()
        bad["schema_version"] = "1.0"
        ok_bad, errs_bad = validate_fingerprint_record(bad)
        self.assertFalse(ok_bad)
        self.assertTrue(len(errs_bad) > 0)

    def test_exact_hash_structural_derivative_false_positive_and_suspicious_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            exact_jar = os.path.join(td, "completely_renamed.jar")
            with zipfile.ZipFile(exact_jar, "w") as z:
                z.writestr("org/synthetic/alpha/AlphaMain.class", _class_bytes(["SYNTHETIC_ALPHA_SIG_1"]))
            fh_exact = compute_file_hashes(exact_jar)

            db = FingerprintDatabase(revision="unit-test-1")
            ok, errs = db.add_record(_sample_record(sha256_list=[fh_exact.sha256]))
            self.assertTrue(ok, errs)
            matcher = FingerprintMatcher(db)

            res_exact = matcher.match(fh_exact, extract_jar_features(exact_jar))
            self.assertEqual(res_exact.classification, MatchClassification.EXACT_HASH_MATCH)
            self.assertTrue(res_exact.is_synthetic_fixture)

            deriv_jar = os.path.join(td, "modified_derivative.jar")
            with zipfile.ZipFile(deriv_jar, "w") as z:
                z.writestr("org/synthetic/alpha/AlphaMain.class", _class_bytes(["SYNTHETIC_ALPHA_SIG_1", "EXTRA_PATCH"]))
                z.writestr("org/synthetic/alpha/AlphaModules.class", _class_bytes(["SYNTHETIC_ALPHA_SIG_2"]))
            res_deriv = matcher.match(compute_file_hashes(deriv_jar), extract_jar_features(deriv_jar))
            self.assertEqual(res_deriv.classification, MatchClassification.MODIFIED_DERIVATIVE_MATCH)
            self.assertIn("hash:differs_from_known_release", res_deriv.conflicting_signals)

            fp_jar = os.path.join(td, "sodium_legit.jar")
            with zipfile.ZipFile(fp_jar, "w") as z:
                z.writestr("fabric.mod.json", '{"id":"sodium","version":"0.6.0"}')
                z.writestr("org/synthetic/alpha/AlphaMain.class", _class_bytes(["SYNTHETIC_ALPHA_SIG_1"]))
            res_fp = matcher.match(compute_file_hashes(fp_jar), extract_jar_features(fp_jar))
            self.assertEqual(res_fp.classification, MatchClassification.NO_KNOWN_MATCH)

            susp_jar = os.path.join(td, "unknown_suspicious.jar")
            with zipfile.ZipFile(susp_jar, "w") as z:
                z.writestr(
                    "a/b/c/x.class",
                    _class_bytes([
                        "java/lang/Runtime",
                        "exec",
                        "https://discord.com/api/webhooks/123/abc",
                        "powershell",
                    ]),
                )
            res_susp = matcher.match(compute_file_hashes(susp_jar), extract_jar_features(susp_jar))
            self.assertEqual(res_susp.classification, MatchClassification.SUSPICIOUS_UNKNOWN)


if __name__ == "__main__":
    unittest.main()
