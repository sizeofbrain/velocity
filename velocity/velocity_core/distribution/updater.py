import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from ..evidence import FingerprintMatchResult
from ..status import Diagnostic, ScanStatus


def canonical_manifest_bytes(manifest: Dict[str, Any]) -> bytes:
    payload = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest_ed25519(manifest: Dict[str, Any], private_key_pem: bytes) -> str:
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    sig = key.sign(canonical_manifest_bytes(manifest))
    return base64.b64encode(sig).decode("ascii")


def verify_manifest_ed25519(manifest: Dict[str, Any], public_key_pem: bytes) -> Tuple[bool, Optional[str]]:
    sig_b64 = manifest.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False, "missing_signature"
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        pub = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(pub, Ed25519PublicKey):
            return False, "invalid_public_key_type"
        pub.verify(sig, canonical_manifest_bytes(manifest))
        return True, None
    except (InvalidSignature, ValueError, TypeError) as exc:
        return False, f"signature_verification_failed:{type(exc).__name__}"


@dataclass
class ManifestVerificationResult:
    status: ScanStatus
    revision: Optional[str] = None
    verified_files: List[str] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)


class DistributionClient:
    def __init__(self, cache_dir: Path, pinned_public_key_pem: bytes) -> None:
        self.cache_dir = cache_dir
        self.pinned_public_key_pem = pinned_public_key_pem
        self.active_dir = cache_dir / "active"
        self.previous_dir = cache_dir / "previous"
        self.state_file = cache_dir / "state.json"

    def verify_bundle(self, bundle_dir: Path) -> ManifestVerificationResult:
        manifest_path = bundle_dir / "manifest.json"
        if not manifest_path.is_file():
            return ManifestVerificationResult(
                status=ScanStatus.FAILED,
                diagnostics=[Diagnostic("manifest_missing", "error", "manifest.json not found", target=str(bundle_dir))],
            )
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return ManifestVerificationResult(
                status=ScanStatus.FAILED,
                diagnostics=[Diagnostic("manifest_parse_error", "error", str(exc), target=str(manifest_path))],
            )

        ok_sig, sig_err = verify_manifest_ed25519(manifest, self.pinned_public_key_pem)
        if not ok_sig:
            return ManifestVerificationResult(
                status=ScanStatus.FAILED,
                revision=manifest.get("revision"),
                diagnostics=[Diagnostic("invalid_signature", "error", sig_err or "signature failed", target=str(manifest_path))],
            )

        files = manifest.get("files", {})
        if not isinstance(files, dict):
            return ManifestVerificationResult(
                status=ScanStatus.FAILED,
                diagnostics=[Diagnostic("invalid_manifest_files", "error", "manifest.files must be an object")],
            )

        verified: List[str] = []
        for rel_path, expected_sha256 in files.items():
            target = (bundle_dir / rel_path).resolve()
            if not str(target).startswith(str(bundle_dir.resolve())):
                return ManifestVerificationResult(
                    status=ScanStatus.FAILED,
                    diagnostics=[Diagnostic("manifest_path_traversal", "error", f"Unsafe path in manifest: {rel_path}")],
                )
            if not target.is_file():
                return ManifestVerificationResult(
                    status=ScanStatus.FAILED,
                    diagnostics=[Diagnostic("missing_bundle_file", "error", f"Missing file: {rel_path}")],
                )
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual.lower() != str(expected_sha256).lower():
                return ManifestVerificationResult(
                    status=ScanStatus.FAILED,
                    diagnostics=[Diagnostic("checksum_mismatch", "error", f"SHA-256 mismatch for {rel_path}")],
                )
            verified.append(rel_path)

        return ManifestVerificationResult(
            status=ScanStatus.COMPLETED,
            revision=str(manifest.get("revision", "unknown")),
            verified_files=verified,
        )

    def install_verified_bundle(self, bundle_dir: Path) -> ManifestVerificationResult:
        check = self.verify_bundle(bundle_dir)
        if check.status != ScanStatus.COMPLETED:
            return check
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        if self.active_dir.exists():
            if self.previous_dir.exists():
                shutil.rmtree(self.previous_dir)
            shutil.copytree(self.active_dir, self.previous_dir)
            shutil.rmtree(self.active_dir)
        shutil.copytree(bundle_dir, self.active_dir)
        state = {
            "active_revision": check.revision,
            "has_rollback": self.previous_dir.is_dir(),
        }
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_file)
        return check

    def rollback(self) -> Tuple[bool, str]:
        if not self.previous_dir.is_dir():
            return False, "No previous verified database bundle available for rollback"
        if self.active_dir.exists():
            shutil.rmtree(self.active_dir)
        shutil.copytree(self.previous_dir, self.active_dir)
        shutil.rmtree(self.previous_dir)
        rev = "unknown"
        mp = self.active_dir / "manifest.json"
        if mp.is_file():
            try:
                rev = str(json.loads(mp.read_text(encoding="utf-8")).get("revision", "unknown"))
            except (OSError, ValueError):
                pass
        self.state_file.write_text(
            json.dumps({"active_revision": rev, "has_rollback": False}, indent=2),
            encoding="utf-8",
        )
        return True, rev


def create_submission_payload(match: FingerprintMatchResult, sha256_hex: str) -> Dict[str, Any]:
    return {
        "submission_schema": "1.0",
        "review_required": True,
        "privacy_redacted": True,
        "sha256": sha256_hex,
        "classification": match.classification.value,
        "matched_signals": list(match.matched_signals),
        "conflicting_signals": list(match.conflicting_signals),
        "analyzer_version": match.analyzer_version,
        "database_revision": match.database_revision,
        "notes": "Submitted locally for maintainer review; absolute paths and personal data omitted.",
    }
