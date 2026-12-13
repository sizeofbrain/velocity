import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from velocity_core.fingerprints import FINGERPRINT_SCHEMA_V2, FingerprintDatabase


def main() -> int:
    db_root = Path(__file__).resolve().parents[1]
    schema_path = db_root / "schemas" / "fingerprint.v2.schema.json"
    schema_path.parent.mkdir(parents=True, exist_ok=True)
    schema_path.write_text(json.dumps(FINGERPRINT_SCHEMA_V2, indent=2), encoding="utf-8")

    db = FingerprintDatabase(revision="ci-validated")
    loaded, errors = db.load_directory(db_root / "fingerprints")
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    files_map = {}
    for fp in sorted((db_root / "fingerprints").rglob("*.json")):
        rel = str(fp.relative_to(db_root)).replace("\\", "/")
        files_map[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()

    manifest_path = db_root / "releases" / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(
            {
                "revision": "2.0.0-unsigned",
                "record_count": loaded,
                "files": files_map,
                "signature": "",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Validated {loaded} fingerprint record(s) with 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
