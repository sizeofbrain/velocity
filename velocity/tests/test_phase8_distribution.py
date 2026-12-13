import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from velocity_core import ScanStatus
from velocity_core.distribution import (
    DistributionClient,
    create_submission_payload,
    sign_manifest_ed25519,
)
from velocity_core.evidence import FingerprintMatchResult, MatchClassification


def _gen_keypair():
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _write_signed_bundle(bundle_dir: Path, revision: str, content: bytes, priv_pem: bytes):
    bundle_dir.mkdir(parents=True, exist_ok=True)
    fp = bundle_dir / "record.json"
    fp.write_bytes(content)
    manifest = {
        "revision": revision,
        "files": {"record.json": hashlib.sha256(content).hexdigest()},
    }
    manifest["signature"] = sign_manifest_ed25519(manifest, priv_pem)
    (bundle_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


class TestPhase8Distribution(unittest.TestCase):
    def test_signed_install_tamper_rejection_and_rollback(self):
        priv_pem, pub_pem = _gen_keypair()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            client = DistributionClient(root / "cache", pub_pem)

            b1 = root / "bundle_v1"
            _write_signed_bundle(b1, "rev-1", b'{"v":1}', priv_pem)
            res1 = client.install_verified_bundle(b1)
            self.assertEqual(res1.status, ScanStatus.COMPLETED)
            self.assertEqual(res1.revision, "rev-1")

            b2 = root / "bundle_v2"
            _write_signed_bundle(b2, "rev-2", b'{"v":2}', priv_pem)
            res2 = client.install_verified_bundle(b2)
            self.assertEqual(res2.status, ScanStatus.COMPLETED)
            self.assertEqual(res2.revision, "rev-2")

            ok_rb, rev_after = client.rollback()
            self.assertTrue(ok_rb)
            self.assertEqual(rev_after, "rev-1")

            b_tampered = root / "bundle_tampered"
            _write_signed_bundle(b_tampered, "rev-3", b'{"v":3}', priv_pem)
            (b_tampered / "record.json").write_bytes(b'{"v":999}')
            res_tamp = client.verify_bundle(b_tampered)
            self.assertEqual(res_tamp.status, ScanStatus.FAILED)
            self.assertEqual(res_tamp.diagnostics[0].code, "checksum_mismatch")

            other_priv, _ = _gen_keypair()
            b_wrong_sig = root / "bundle_wrong_sig"
            _write_signed_bundle(b_wrong_sig, "rev-4", b'{"v":4}', other_priv)
            res_sig = client.verify_bundle(b_wrong_sig)
            self.assertEqual(res_sig.status, ScanStatus.FAILED)
            self.assertEqual(res_sig.diagnostics[0].code, "invalid_signature")

    def test_submission_payload_omits_absolute_paths(self):
        match = FingerprintMatchResult(
            target_path="C:\\Users\\Alice\\AppData\\Roaming\\.minecraft\\mods\\unknown.jar",
            classification=MatchClassification.SUSPICIOUS_UNKNOWN,
            fingerprint_id=None,
            client_family=None,
            display_name=None,
            score=20.0,
            confidence=0.35,
            matched_signals=["java.lang.Runtime.exec"],
        )
        payload = create_submission_payload(match, "a" * 64)
        serialized = json.dumps(payload)
        self.assertNotIn("Alice", serialized)
        self.assertTrue(payload["review_required"])


if __name__ == "__main__":
    unittest.main()
