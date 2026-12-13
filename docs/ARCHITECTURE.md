# Velocity Architecture

Velocity separates deterministic forensic collection, archive/bytecode parsing, fingerprint matching, platform inspection, signed database distribution, and optional ML Beta inference into independent modules under `velocity_core/`.

## Package Structure

| Module | Responsibility |
| --- | --- |
| `velocity_core/status.py` | Canonical 7-state `ScanStatus` enum and `StageResult` / `CapabilityStatus` dataclasses. |
| `velocity_core/config.py` | Validated `VelocityConfig` and `VelocityMLConfig` (ML disabled by default). |
| `velocity_core/paths.py` | Safe cross-platform path validation, traversal rejection, and non-recursive `safe_open_path`. |
| `velocity_core/text_fold.py` | Unicode NFKC normalization, zero-width stripping, and Cyrillic/Greek homoglyph folding. |
| `velocity_core/archive.py` | Bounded `SafeArchiveReader` with zip-bomb ratios, traversal checks, duplicate entry tracking, nested JAR inspection, and disguised `.class` magic detection. |
| `velocity_core/evidence.py` | Structured `EvidenceRecord`, `ScanReport`, deterministic JSON serialization, and escaped HTML report renderer. |
| `velocity_core/hashing.py` | Streaming SHA-256 / SHA-1 hashing, SQLite hash cache, and structural/fuzzy archive signature generation. |
| `velocity_core/bytecode.py` | Pure-Python JVM `.class` constant-pool parser for offline fallback and fast metadata extraction. |
| `velocity_core/fingerprints/` | Schema v2.0 validator (`jsonschema`), local database loader, and 9-tier `FingerprintMatcher` with false-positive exclusions. |
| `velocity_core/decompiler/` | `DecompilerEngine` orchestrating the compiled OW2 ASM 9.11.1 JAR analyzer plus selectable Vineflower/CFR source decompilers with timeout and content-hash caching. |
| `velocity_core/discovery/` | Heuristic launcher and instance discovery (Vanilla, Prism, MultiMC, Modrinth, CurseForge, Lunar, Badlion, Feather, Pojav/FoldCraft) resilient to renamed folders. |
| `velocity_core/platforms/` | OS-specific collectors (`windows.py`, `linux.py`, `android.py`) behind a common `PlatformCollector` interface reporting explicit `ScanStatus`. |
| `velocity_core/pipelines/` | Three composable scan modes: `FlashPipeline` (fast metadata/hash/fingerprint), `ProPipeline` (deep ASM bytecode + optional decompiler + launcher discovery), and `LivePipeline` (runtime process/JVM/platform collector). |
| `velocity_core/distribution/` | Ed25519 signature verification (`cryptography`), SHA-256 manifest checks, atomic install with rollback, and privacy-redacted community submission builder. |
| `velocity_core/ml_beta/` | Strictly optional feature extractor, checksum/metadata-gated runtime, and local feedback store with conflict detection and family-leakage split validation. |

## Data Flow

1. **Input & Discovery**: Targets come from explicit CLI paths or `LauncherDiscovery` heuristics.
2. **Safe Archive Inspection**: Every JAR/ZIP is opened read-only through `SafeArchiveReader` with strict size/entry/ratio bounds.
3. **Hashing & Caching**: Streaming SHA-256/SHA-1 hashes are checked against the SQLite cache before deeper inspection.
4. **Bytecode & Fingerprint Analysis**: `FlashPipeline` runs fast constant-pool parsing and `FingerprintMatcher`; `ProPipeline` invokes the compiled OW2 ASM 9.11.1 analyzer (and optional Vineflower/CFR decompiler) with content-hash caching.
5. **Optional ML Beta Gate**: Only if `config.velocity_ml.enabled` is `True` and the model artifact passes metadata + SHA-256 validation does `MLBetaRuntime` emit advisory `ml_predictions`, kept strictly separate from deterministic findings.
6. **Reporting**: `ScanReport` outputs both deterministic JSON and XSS-escaped HTML with explicit per-stage `ScanStatus` and capability tables.
