from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Dict, List, Set, Tuple


ALLOWED_FEEDBACK_LABELS = (
    "confirmed_match",
    "incorrect_match",
    "unknown",
    "needs_review",
    "false_positive",
    "modified_derivative",
    "uncertain",
)


@dataclass(frozen=True)
class FeedbackRecord:
    sha256: str
    label: str
    label_source: str
    client_family: str
    features: Dict[str, float] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, object]:
        return {
            "sha256": self.sha256,
            "label": self.label,
            "label_source": self.label_source,
            "client_family": self.client_family,
            "features": self.features,
            "created_at": self.created_at,
        }


class FeedbackStore:
    def __init__(self, store_path: Path) -> None:
        self.store_path = store_path

    def load_all(self) -> List[FeedbackRecord]:
        if not self.store_path.is_file():
            return []
        raw = json.loads(self.store_path.read_text(encoding="utf-8"))
        return [FeedbackRecord(**item) for item in raw]

    def add(self, record: FeedbackRecord) -> Tuple[bool, str]:
        if record.label not in ALLOWED_FEEDBACK_LABELS:
            return False, f"Invalid label: {record.label}"
        if not record.sha256 or len(record.sha256) != 64:
            return False, "Feedback record requires a valid 64-char SHA-256 hash"
        if not record.label_source:
            return False, "Feedback record requires an explicit label_source"
        existing = self.load_all()
        for prev in existing:
            if prev.sha256 == record.sha256:
                if prev.label != record.label:
                    return False, f"Conflicting label for {record.sha256}: {prev.label} vs {record.label}"
                return False, f"Duplicate sample {record.sha256}"
        existing.append(record)
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self.store_path.write_text(
            json.dumps([r.to_dict() for r in existing], indent=2),
            encoding="utf-8",
        )
        return True, "recorded"


def validate_family_split(
    train_records: List[FeedbackRecord],
    test_records: List[FeedbackRecord],
) -> Tuple[bool, List[str]]:
    train_families: Set[str] = {r.client_family.lower() for r in train_records if r.client_family}
    test_families: Set[str] = {r.client_family.lower() for r in test_records if r.client_family}
    overlap = sorted(train_families & test_families)
    if overlap:
        return False, [f"family_leakage:{fam}" for fam in overlap]
    train_hashes = {r.sha256 for r in train_records}
    test_hashes = {r.sha256 for r in test_records}
    hash_overlap = sorted(train_hashes & test_hashes)
    if hash_overlap:
        return False, [f"sample_leakage:{h}" for h in hash_overlap]
    return True, []
