# Velocity Technical Research & Upstream Verification

Date accessed: 2026-12-13

All tool versions, coordinates, and compatibility notes below were verified against primary upstream repositories and official documentation before selection.

## 1. Java Bytecode Analysis & Decompilers

### OW2 ASM
- **Official site**: https://asm.ow2.io/
- **Maven Central**: https://mvnrepository.com/artifact/org.ow2.asm/asm
- **Latest verified release**: `9.11.1` (released October 17–18, 2026)
- **Maven coordinates**: `org.ow2.asm:asm:9.11.1` (plus `asm-tree`, `asm-analysis` as needed)
- **License**: BSD 3-Clause
- **Rationale**: Industry-standard, lightweight, fast JVM bytecode reader/analyzer used by OpenJDK, Gradle, and Kotlin. Ideal for static class-file inspection (descriptors, method/field signatures, inheritance, instruction patterns) without executing target classes.

### Vineflower
- **Official repository**: https://github.com/Vineflower/vineflower
- **Releases & version history**: https://github.com/Vineflower/vineflower/releases/ and https://vineflower.org/version-history/
- **Latest verified release**: `1.12.0` (released April 29, 2026)
- **Maven coordinates**: `org.vineflower:vineflower:1.12.0`
- **Java requirement**: Java 17+ (for Vineflower 1.11+) — compatible with OpenJDK 17.0.21.1 in this environment.
- **CLI invocation**: `java -jar vineflower.jar <arguments> <source> <destination>`
- **Rationale**: Actively maintained fork of Fernflower/ForgeFlower/Fabric Fernflower with Java 21+ support (records, sealed classes, pattern matching), multithreaded decompilation, and high output fidelity for Minecraft Fabric/Forge/NeoForge mods.

### CFR
- **Official repository**: https://github.com/leibnitz27/cfr
- **Releases**: https://github.com/leibnitz27/cfr/releases
- **Latest verified release**: `0.152` (released December 11, 2021)
- **Java requirement**: Java 6+ runtime; supports decompiling modern Java features (records, sealed classes, switch expressions, Java 15+).
- **CLI invocation**: `java -jar cfr-0.152.jar <jar_or_class> --outputdir <dir>`
- **Rationale**: Complementary selectable decompiler engine that handles obfuscated control flow and older bytecode quirks well when Vineflower fails or produces partial output.

## 2. Optional Native Acceleration (Rust / PyO3)

### PyO3 & maturin
- **Official repository**: https://github.com/PyO3/maturin
- **Releases**: https://github.com/pyo3/maturin/releases
- **Latest verified release**: `maturin v1.16.0` (released October 29, 2026; supports `pyo3 0.29+`, MSRV Rust `1.89.0`)
- **License**: Apache-2.0 / MIT
- **Environment status**: `rustc` and `cargo` are not installed in the current Linux sandbox. All performance-critical scanning, hashing, and archive indexing components will therefore ship with a full, tested Python fallback first, with a clean interface ready for an optional Rust/PyO3 extension crate built and benchmarked in CI or a Rust-enabled environment.

## 3. Optional ML Beta Libraries (Disabled by Default)

### LightGBM
- **Official repository**: https://github.com/lightgbm-org/LightGBM (moved from `microsoft/LightGBM` in March 2026)
- **Releases**: https://github.com/lightgbm-org/LightGBM/releases
- **Latest verified release**: `v4.7.0` (released July 18, 2026)
- **Rationale**: Fast CPU inference and small model artifacts for the optional `/flash` tabular classifier profile.

### scikit-learn
- **Official repository**: https://github.com/scikit-learn/scikit-learn
- **Releases**: https://github.com/scikit-learn/scikit-learn/releases
- **Latest verified release**: `1.9.1` (released September 11, 2026)
- **Rationale**: Provides `RandomForestClassifier`, `HistGradientBoostingClassifier`, `IsolationForest`, `OneClassSVM`, and calibration/evaluation metrics (`precision_score`, `recall_score`, `f1_score`, `confusion_matrix`) for optional `/pro` and `/live` ML profiles.

## 4. External Hash Verification (Opt-In Only)

### Modrinth API v2
- **Bulk hash endpoint**: `POST https://api.modrinth.com/v2/version_files` (accepts JSON `{"hashes": [...], "algorithm": "sha1"|"sha512"}`)
- **Reference**: Modrinth API v2 (also observed in upstream ModMenu and PrismLauncher clients).
- **Design decision**: Must be strictly opt-in (`allow_network=False` by default) so Velocity remains fast and fully functional offline. When enabled, use bulk `POST /v2/version_files` with SHA-512 verification rather than unbatched per-file SHA-1 calls.
