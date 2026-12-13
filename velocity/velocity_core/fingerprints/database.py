from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .schema import validate_fingerprint_record


@dataclass
class FingerprintRecord:
    raw: Dict[str, Any]
    fingerprint_id: str
    client_family: str
    display_name: str
    classification: str
    verification_status: str
    sha256_set: Set[str] = field(default_factory=set)
    sha1_set: Set[str] = field(default_factory=set)
    sha512_set: Set[str] = field(default_factory=set)
    blake3_set: Set[str] = field(default_factory=set)
    package_signatures: List[str] = field(default_factory=list)
    class_signatures: List[str] = field(default_factory=list)
    string_signatures: List[str] = field(default_factory=list)
    resource_signatures: List[str] = field(default_factory=list)
    known_false_positives: Set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FingerprintRecord":
        hashes = data.get("hashes", {})
        return cls(
            raw=data,
            fingerprint_id=data["fingerprint_id"],
            client_family=data["client_family"],
            display_name=data["display_name"],
            classification=data["classification"],
            verification_status=data["source"]["verification_status"],
            sha256_set={h.lower() for h in hashes.get("sha256", [])},
            sha1_set={h.lower() for h in hashes.get("sha1", [])},
            sha512_set={h.lower() for h in hashes.get("sha512", [])},
            blake3_set={h.lower() for h in hashes.get("blake3", [])},
            package_signatures=list(data.get("package_signatures", [])),
            class_signatures=list(data.get("class_signatures", [])),
            string_signatures=list(data.get("string_signatures", [])),
            resource_signatures=list(data.get("resource_signatures", [])),
            known_false_positives=set(data.get("known_false_positives", [])),
        )


class FingerprintDatabase:
    def __init__(self, revision: str = "local-0") -> None:
        self.revision = revision
        self.records: Dict[str, FingerprintRecord] = {}
        self.by_sha256: Dict[str, List[str]] = {}
        self.by_sha1: Dict[str, List[str]] = {}
        self.by_sha512: Dict[str, List[str]] = {}
        self.load_errors: List[str] = []

    def add_record(self, data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        ok, errors = validate_fingerprint_record(data)
        if not ok:
            return False, errors
        fid = data["fingerprint_id"]
        if fid in self.records:
            return False, [f"duplicate fingerprint_id: {fid}"]
        rec = FingerprintRecord.from_dict(data)
        self.records[fid] = rec
        for h in rec.sha256_set:
            self.by_sha256.setdefault(h, []).append(fid)
        for h in rec.sha1_set:
            self.by_sha1.setdefault(h, []).append(fid)
        for h in rec.sha512_set:
            self.by_sha512.setdefault(h, []).append(fid)
        return True, []

    def load_directory(self, directory: Path) -> Tuple[int, List[str]]:
        loaded = 0
        errors: List[str] = []
        if not directory.is_dir():
            return 0, [f"directory not found: {directory}"]
        for path in sorted(directory.rglob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"{path}: {exc}")
                continue
            if isinstance(raw, dict) and "schema_version" in raw:
                ok, rec_errs = self.add_record(raw)
                if ok:
                    loaded += 1
                else:
                    errors.extend(f"{path}: {e}" for e in rec_errs)
        self.load_errors.extend(errors)
        return loaded, errors

    def lookup_hash(self, sha256: Optional[str] = None, sha1: Optional[str] = None, sha512: Optional[str] = None) -> List[FingerprintRecord]:
        matched_ids: Set[str] = set()
        if sha256 and sha256.lower() in self.by_sha256:
            matched_ids.update(self.by_sha256[sha256.lower()])
        if sha512 and sha512.lower() in self.by_sha512:
            matched_ids.update(self.by_sha512[sha512.lower()])
        if sha1 and sha1.lower() in self.by_sha1:
            matched_ids.update(self.by_sha1[sha1.lower()])
        return [self.records[fid] for fid in sorted(matched_ids)]
