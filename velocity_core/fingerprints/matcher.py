from typing import List, Optional, Set, Tuple

from ..bytecode import JarFeatureExtraction
from ..evidence import FingerprintMatchResult, MatchClassification
from ..hashing import FileHashes
from ..status import ScanStatus
from ..text_fold import fold_lower
from .database import FingerprintDatabase, FingerprintRecord


class FingerprintMatcher:
    def __init__(self, database: FingerprintDatabase, analyzer_version: str = "2.0.0") -> None:
        self.database = database
        self.analyzer_version = analyzer_version

    def match(
        self,
        hashes: Optional[FileHashes],
        features: JarFeatureExtraction,
        evidence_ids: Optional[List[str]] = None,
    ) -> FingerprintMatchResult:
        ev_ids = list(evidence_ids or [])
        if features.status in (ScanStatus.FAILED, ScanStatus.UNAVAILABLE, ScanStatus.INSUFFICIENT_PERMISSIONS):
            return FingerprintMatchResult(
                target_path=features.target_path,
                classification=MatchClassification.INCONCLUSIVE,
                fingerprint_id=None,
                client_family=None,
                display_name=None,
                score=0.0,
                confidence=0.0,
                evidence_ids=ev_ids,
                database_revision=self.database.revision,
                analyzer_version=self.analyzer_version,
                explanation=f"Archive inspection did not complete ({features.status.value}).",
            )

        if hashes is not None:
            hash_hits = self.database.lookup_hash(
                sha256=hashes.sha256,
                sha1=hashes.sha1,
                sha512=hashes.sha512,
            )
            if hash_hits:
                rec = hash_hits[0]
                matched = []
                if hashes.sha256.lower() in rec.sha256_set:
                    matched.append("hash:sha256")
                if hashes.sha512.lower() in rec.sha512_set:
                    matched.append("hash:sha512")
                if hashes.sha1.lower() in rec.sha1_set:
                    matched.append("hash:sha1")
                return FingerprintMatchResult(
                    target_path=features.target_path,
                    classification=MatchClassification.EXACT_HASH_MATCH,
                    fingerprint_id=rec.fingerprint_id,
                    client_family=rec.client_family,
                    display_name=rec.display_name,
                    score=100.0,
                    confidence=0.99,
                    matched_signals=matched,
                    evidence_ids=ev_ids,
                    database_revision=self.database.revision,
                    analyzer_version=self.analyzer_version,
                    explanation=f"Exact cryptographic hash match for {rec.display_name} ({rec.fingerprint_id}).",
                    is_synthetic_fixture=(rec.classification == "synthetic_fixture"),
                )

        best_score = 0.0
        best_result: Optional[FingerprintMatchResult] = None

        pkg_set = set(features.packages)
        cls_set = set(features.class_names)
        cls_basenames = {c.rsplit("/", 1)[-1] for c in features.class_names}
        all_folded_strings = {fold_lower(s) for s in features.strings} | {fold_lower(s) for s in features.folded_strings}
        res_set = set(features.resources)

        for rec in self.database.records.values():
            if features.mod_id and features.mod_id in rec.known_false_positives:
                continue
            matched: List[str] = []
            unmatched: List[str] = []
            conflicting: List[str] = []
            score = 0.0

            pkg_hits = 0
            for ps in rec.package_signatures:
                if any(p.startswith(ps) for p in pkg_set):
                    matched.append(f"package:{ps}")
                    pkg_hits += 1
                    score += 30.0
                else:
                    unmatched.append(f"package:{ps}")

            cls_hits = 0
            for cs in rec.class_signatures:
                if cs in cls_set or cs in cls_basenames:
                    matched.append(f"class:{cs}")
                    cls_hits += 1
                    score += 18.0
                else:
                    unmatched.append(f"class:{cs}")

            str_hits = 0
            for ss in rec.string_signatures:
                needle = fold_lower(ss)
                if any(needle in cand for cand in all_folded_strings):
                    matched.append(f"string:{ss}")
                    str_hits += 1
                    score += 8.0
                else:
                    unmatched.append(f"string:{ss}")

            res_hits = 0
            for rs in rec.resource_signatures:
                if rs in res_set:
                    matched.append(f"resource:{rs}")
                    res_hits += 1
                    score += 15.0
                else:
                    unmatched.append(f"resource:{rs}")

            if score <= 0.0:
                continue

            if hashes is not None and (rec.sha256_set or rec.sha512_set):
                conflicting.append("hash:differs_from_known_release")

            if pkg_hits >= 1 and (cls_hits >= 2 or str_hits >= 2):
                classification = (
                    MatchClassification.MODIFIED_DERIVATIVE_MATCH
                    if conflicting
                    else MatchClassification.STRONG_STRUCTURAL_MATCH
                )
                confidence = min(0.92, 0.55 + score / 200.0)
            elif cls_hits >= 2 or (pkg_hits >= 1 and res_hits >= 1):
                classification = MatchClassification.STRONG_STRUCTURAL_MATCH
                confidence = min(0.85, 0.45 + score / 220.0)
            elif len(matched) >= 2:
                classification = MatchClassification.PARTIAL_SIGNATURE_MATCH
                confidence = min(0.65, 0.25 + score / 250.0)
            else:
                classification = MatchClassification.FAMILY_SIMILARITY
                confidence = min(0.40, 0.15 + score / 300.0)

            if score > best_score:
                best_score = score
                best_result = FingerprintMatchResult(
                    target_path=features.target_path,
                    classification=classification,
                    fingerprint_id=rec.fingerprint_id,
                    client_family=rec.client_family,
                    display_name=rec.display_name,
                    score=score,
                    confidence=confidence,
                    matched_signals=matched,
                    unmatched_signals=unmatched[:15],
                    conflicting_signals=conflicting,
                    evidence_ids=ev_ids,
                    database_revision=self.database.revision,
                    analyzer_version=self.analyzer_version,
                    explanation=f"{classification.value}: {len(matched)} signal(s) matched {rec.display_name}.",
                    is_synthetic_fixture=(rec.classification == "synthetic_fixture"),
                )

        if best_result is not None:
            return best_result

        suspicious_signals: List[str] = []
        suspicious_signals.extend(features.api_indicators)
        suspicious_signals.extend(features.obfuscation_indicators)
        if len(suspicious_signals) >= 2:
            return FingerprintMatchResult(
                target_path=features.target_path,
                classification=MatchClassification.SUSPICIOUS_UNKNOWN,
                fingerprint_id=None,
                client_family=None,
                display_name=None,
                score=float(len(suspicious_signals) * 10),
                confidence=min(0.60, 0.20 + len(suspicious_signals) * 0.08),
                matched_signals=suspicious_signals,
                evidence_ids=ev_ids,
                database_revision=self.database.revision,
                analyzer_version=self.analyzer_version,
                explanation=f"No known fingerprint matched, but {len(suspicious_signals)} behavioral/obfuscation indicator(s) were observed.",
            )

        return FingerprintMatchResult(
            target_path=features.target_path,
            classification=MatchClassification.NO_KNOWN_MATCH,
            fingerprint_id=None,
            client_family=None,
            display_name=None,
            score=0.0,
            confidence=0.0,
            evidence_ids=ev_ids,
            database_revision=self.database.revision,
            analyzer_version=self.analyzer_version,
            explanation="No known fingerprint or high-risk anomaly matched.",
        )
