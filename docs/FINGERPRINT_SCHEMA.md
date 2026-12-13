# Fingerprint Schema v2.0

Velocity uses a strict JSON Schema (`velocity_core/fingerprints/schema.py`, validated with `jsonschema`) for all client, ghost-client, injector, and known-benign fingerprint records.

## Required Top-Level Fields

- `schema_version`: Must be `"2.0"`.
- `id`: Unique lowercase slug (e.g., `synthetic_fixture_client`).
- `name`: Human-readable display name.
- `family`: Malware/client family identifier used for grouping and ML leakage prevention.
- `category`: One of `cheat_client`, `ghost_client`, `autoclicker`, `injector`, `exploit_mod`, `suspicious_tool`, `benign_reference`, `synthetic_fixture`.
- `severity`: One of `critical`, `high`, `medium`, `low`, `info`.
- `provenance`: Object documenting `source`, `verified_by`, `created_at`, and `is_synthetic` (boolean). Synthetic test records must set `is_synthetic: true`.
- `signals`: Object containing one or more deterministic indicators:
  - `sha256` / `sha1`: Exact archive hashes.
  - `fuzzy_hashes`: Structural archive hash signatures.
  - `class_names` / `package_prefixes`: JVM class/package patterns.
  - `strings`: Normalized (folded) string literals.
  - `mixin_targets`: Fabric/Forge/NeoForge Mixin target classes.
  - `bytecode_patterns`: Method descriptor, annotation, or invoke-target patterns.
  - `mod_ids`: Fabric/Forge mod IDs (never used alone to bypass detection).
- `false_positive_exclusions`: Optional object listing benign SHA-256 hashes, verified publisher mod IDs, or benign class signatures that suppress false alarms.

## Nine-Tier Match Classification

`FingerprintMatcher` classifies every scanned artifact into one of nine explicit tiers:

1. `exact_hash_match`
2. `strong_structural_match`
3. `modified_derivative_match`
4. `partial_family_match`
5. `behavioral_indicator_only`
6. `suspicious_unknown`
7. `known_benign_excluded`
8. `no_known_match`
9. `inconclusive`

## Validation

Run `python3 fingerprint-database/validation/validate_db.py` locally or via `.github/workflows/fingerprint-db.yml` to validate all records against Schema v2.0 and reject duplicate IDs or malformed signals.
