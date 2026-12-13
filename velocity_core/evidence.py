from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any, Dict, List, Optional

from .paths import escape_html
from .status import Diagnostic, ScanStatus, StageResult


class MatchClassification(str, Enum):
    EXACT_HASH_MATCH = "EXACT_HASH_MATCH"
    KNOWN_VERSION_MATCH = "KNOWN_VERSION_MATCH"
    STRONG_STRUCTURAL_MATCH = "STRONG_STRUCTURAL_MATCH"
    MODIFIED_DERIVATIVE_MATCH = "MODIFIED_DERIVATIVE_MATCH"
    PARTIAL_SIGNATURE_MATCH = "PARTIAL_SIGNATURE_MATCH"
    FAMILY_SIMILARITY = "FAMILY_SIMILARITY"
    SUSPICIOUS_UNKNOWN = "SUSPICIOUS_UNKNOWN"
    NO_KNOWN_MATCH = "NO_KNOWN_MATCH"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class EvidenceRecord:
    evidence_id: str
    source: str
    kind: str
    target_path: str
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "kind": self.kind,
            "target_path": self.target_path,
            "summary": self.summary,
            "details": self.details,
            "timestamp": self.timestamp,
        }


@dataclass
class FingerprintMatchResult:
    target_path: str
    classification: MatchClassification
    fingerprint_id: Optional[str]
    client_family: Optional[str]
    display_name: Optional[str]
    score: float
    confidence: float
    matched_signals: List[str] = field(default_factory=list)
    unmatched_signals: List[str] = field(default_factory=list)
    conflicting_signals: List[str] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)
    database_revision: str = "local-0"
    analyzer_version: str = "2.0.0"
    explanation: str = ""
    is_synthetic_fixture: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_path": self.target_path,
            "classification": self.classification.value,
            "fingerprint_id": self.fingerprint_id,
            "client_family": self.client_family,
            "display_name": self.display_name,
            "score": round(self.score, 4),
            "confidence": round(self.confidence, 4),
            "matched_signals": self.matched_signals,
            "unmatched_signals": self.unmatched_signals,
            "conflicting_signals": self.conflicting_signals,
            "evidence_ids": self.evidence_ids,
            "database_revision": self.database_revision,
            "analyzer_version": self.analyzer_version,
            "explanation": self.explanation,
            "is_synthetic_fixture": self.is_synthetic_fixture,
        }


@dataclass
class ScanReport:
    mode: str
    started_at: str
    completed_at: str
    platform_name: str
    ml_enabled: bool
    database_revision: str
    analyzer_version: str = "2.0.0"
    overall_status: ScanStatus = ScanStatus.COMPLETED
    capabilities: Dict[str, Any] = field(default_factory=dict)
    stages: List[StageResult] = field(default_factory=list)
    matches: List[FingerprintMatchResult] = field(default_factory=list)
    evidence: List[EvidenceRecord] = field(default_factory=list)
    ml_results: List[Dict[str, Any]] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)

    def summary_counts(self) -> Dict[str, int]:
        counts = {
            "exact_matches": 0,
            "strong_structural_matches": 0,
            "modified_derivative_matches": 0,
            "partial_or_family_matches": 0,
            "suspicious_unknown": 0,
            "no_known_match": 0,
            "inconclusive": 0,
            "ml_predictions": len(self.ml_results),
            "unavailable_or_unsupported_stages": 0,
            "failed_stages": 0,
        }
        for m in self.matches:
            if m.classification in (MatchClassification.EXACT_HASH_MATCH, MatchClassification.KNOWN_VERSION_MATCH):
                counts["exact_matches"] += 1
            elif m.classification == MatchClassification.STRONG_STRUCTURAL_MATCH:
                counts["strong_structural_matches"] += 1
            elif m.classification == MatchClassification.MODIFIED_DERIVATIVE_MATCH:
                counts["modified_derivative_matches"] += 1
            elif m.classification in (MatchClassification.PARTIAL_SIGNATURE_MATCH, MatchClassification.FAMILY_SIMILARITY):
                counts["partial_or_family_matches"] += 1
            elif m.classification == MatchClassification.SUSPICIOUS_UNKNOWN:
                counts["suspicious_unknown"] += 1
            elif m.classification == MatchClassification.NO_KNOWN_MATCH:
                counts["no_known_match"] += 1
            else:
                counts["inconclusive"] += 1
        for st in self.stages:
            if st.status in (ScanStatus.UNAVAILABLE, ScanStatus.UNSUPPORTED, ScanStatus.INSUFFICIENT_PERMISSIONS):
                counts["unavailable_or_unsupported_stages"] += 1
            elif st.status == ScanStatus.FAILED:
                counts["failed_stages"] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "platform": self.platform_name,
            "ml_enabled": self.ml_enabled,
            "database_revision": self.database_revision,
            "analyzer_version": self.analyzer_version,
            "overall_status": self.overall_status.value,
            "summary": self.summary_counts(),
            "capabilities": self.capabilities,
            "stages": [s.to_dict() for s in self.stages],
            "matches": [m.to_dict() for m in self.matches],
            "evidence": [e.to_dict() for e in self.evidence],
            "ml_results": self.ml_results,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=False)

    def to_html(self) -> str:
        counts = self.summary_counts()
        rows_html = []
        for m in self.matches:
            rows_html.append(
                "<tr>"
                f"<td>{escape_html(m.target_path)}</td>"
                f"<td>{escape_html(m.classification.value)}</td>"
                f"<td>{escape_html(m.display_name or m.client_family or '-')}</td>"
                f"<td>{m.score:.2f}</td>"
                f"<td>{m.confidence:.2f}</td>"
                f"<td>{escape_html(m.explanation)}</td>"
                "</tr>"
            )
        stage_rows = []
        for s in self.stages:
            stage_rows.append(
                "<tr>"
                f"<td>{escape_html(s.stage_name)}</td>"
                f"<td>{escape_html(s.status.value)}</td>"
                f"<td>{len(s.diagnostics)}</td>"
                "</tr>"
            )
        return (
            "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
            "<title>Velocity Forensic Report</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6edf3;padding:24px;}"
            "table{width:100%;border-collapse:collapse;margin:16px 0;background:#121821;}"
            "th,td{border:1px solid #263241;padding:8px 10px;text-align:left;font-size:13px;}"
            "th{background:#182230;color:#8cc4ff;}.meta{color:#9aa7b8;font-size:13px;}</style></head><body>"
            f"<h1>Velocity Forensic Report ({escape_html(self.mode.upper())})</h1>"
            f"<div class='meta'>Status: {escape_html(self.overall_status.value)} | Platform: {escape_html(self.platform_name)} | "
            f"DB: {escape_html(self.database_revision)} | ML Beta: {'enabled' if self.ml_enabled else 'disabled'}</div>"
            "<h2>Summary</h2><table><tr>"
            "<th>Exact</th><th>Strong Structural</th><th>Modified Derivative</th>"
            "<th>Suspicious Unknown</th><th>No Known Match</th><th>Inconclusive</th><th>Unavailable/Failed Stages</th></tr>"
            f"<tr><td>{counts['exact_matches']}</td><td>{counts['strong_structural_matches']}</td>"
            f"<td>{counts['modified_derivative_matches']}</td><td>{counts['suspicious_unknown']}</td>"
            f"<td>{counts['no_known_match']}</td><td>{counts['inconclusive']}</td>"
            f"<td>{counts['unavailable_or_unsupported_stages'] + counts['failed_stages']}</td></tr></table>"
            "<h2>Findings</h2><table><tr><th>Target</th><th>Classification</th><th>Match</th><th>Score</th><th>Confidence</th><th>Explanation</th></tr>"
            + ("".join(rows_html) if rows_html else "<tr><td colspan='6'>No targets evaluated.</td></tr>")
            + "</table><h2>Stages</h2><table><tr><th>Stage</th><th>Status</th><th>Diagnostics</th></tr>"
            + ("".join(stage_rows) if stage_rows else "<tr><td colspan='3'>No stages recorded.</td></tr>")
            + "</table></body></html>"
        )
