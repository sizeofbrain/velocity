# Changelog

## 2.0.0-v1 (2026-12-13)

### Stabilization of Legacy `velocity.py`
- Preserved unmodified original script at `legacy/velocity.py`.
- Fixed infinite recursion in `xopen()` on Windows.
- Fixed UserAssist decoding to use standard ROT-13 instead of broken XOR `0x13`.
- Fixed `SCAN_RUNNING_FIX = False` typo to `SCAN_RUNNING = False`.
- Hardened HTML escaping (`html.escape(..., quote=True)`) to prevent attribute/tag XSS.
- Fixed unclosed report file handle using `with open(...)` and cleaned up stale `/efficient` text.

### Modular Platform (`velocity_core/` & `velocity_cli.py`)
- Added 7-state `ScanStatus` model and validated `VelocityConfig` (`velocity_ml.enabled = False` by default).
- Added `SafeArchiveReader` (zip-bomb, path traversal, duplicate entry, nested JAR, disguised `.class` magic).
- Added SQLite-cached streaming SHA-256/SHA-1 hashing and structural archive signatures.
- Added Schema v2.0 fingerprint validator (`jsonschema`) and 9-tier `FingerprintMatcher` with false-positive exclusions.
- Built and compiled OW2 ASM 9.11.1 bytecode analyzer (`java_analyzer/build/velocity-bytecode-analyzer-2.0.0.jar`) and `DecompilerEngine` (ASM + optional Vineflower/CFR + content-hash caching).
- Added heuristic `LauncherDiscovery` and cross-platform collectors (`windows.py`, `linux.py`, `android.py`).
- Added `FlashPipeline`, `ProPipeline`, and `LivePipeline` with JSON and escaped HTML reporting.
- Added Ed25519-signed database updater with rollback and privacy-redacted submission generator.
- Added strictly optional `velocity_core/ml_beta/` (feature extractor, artifact-gated runtime, feedback store with conflict and family-leakage detection).
- Added optional `rust_accel/` PyO3 crate and GitHub Actions workflows (`ci.yml`, `fingerprint-db.yml`, `ml-evaluation.yml`, `release.yml`).
- Verified 24/24 unit tests on Linux x86_64 (Python 3.11.2, OpenJDK 17.0.21.1).
