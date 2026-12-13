# Velocity — Minecraft Forensic & Mod Integrity Platform

Velocity is a modular, read-only forensic inspection platform for Minecraft environments. It replaces and stabilizes the legacy single-file `velocity.py` script with a deterministic multi-layer archive, bytecode, fingerprint, and platform-inspection architecture while preserving the legacy REPL for compatibility.

## Core Design Guarantees

- **Read-only forensic collection**: Never executes scanned JARs, classes, native libraries, or unknown binaries. Never attempts AV/EDR/sandbox evasion.
- **Explicit capability honesty**: Every scan stage and platform collector reports one of seven explicit states (`completed`, `partially_completed`, `unsupported`, `unavailable`, `insufficient_permissions`, `failed`, `skipped_by_config`). Unavailable checks are never rendered as clean.
- **Deterministic core**: All core findings rely on deterministic archive inspection, cryptographic/fuzzy hashing, JVM bytecode analysis (OW2 ASM 9.11.1 + Python fallback), and structured Schema v2.0 fingerprint matching.
- **Strictly optional Velocity ML Beta**: Disabled by default (`velocity_ml.enabled = false`). Never initializes, downloads, or predicts unless explicitly enabled by configuration or CLI flag, and enforces artifact validation and SHA-256 verification.

## Quick Start

```bash
python3 velocity_cli.py capabilities
python3 velocity_cli.py flash --target /path/to/mods --json report.json --html report.html
python3 velocity_cli.py pro --target /path/to/mods --json report_pro.json
python3 velocity_cli.py live --json report_live.json
```

Run the full test suite and database validation:

```bash
python3 -m unittest discover -s tests -v
python3 fingerprint-database/validation/validate_db.py
python3 tests/benchmark.py
```

## Measured Local Benchmark (Linux x86_64, Python 3.11.2)

Workload: 10 synthetic JARs (25 classes each, 250 classes total, clearly labeled synthetic test fixtures).

| Runner | Elapsed Time | Notes |
| --- | --- | --- |
| Legacy `velocity.py` `analyze_jar` | 5,528.08 ms | Sequential, blocks on per-JAR Modrinth HTTP lookups |
| Velocity 2.0 `FlashPipeline` (cold cache, offline) | 20.06 ms | Concurrent workers, offline deterministic analysis |
| Velocity 2.0 `FlashPipeline` (warm hash cache, offline) | 17.11 ms | Reuses persistent SQLite SHA-256 cache |

## Repository Layout

- `velocity_cli.py` — Modular CLI entry point (`flash`, `pro`, `live`, `capabilities`, `db-update`).
- `velocity.py` — Stabilized legacy interactive REPL (6 critical bugs fixed).
- `legacy/velocity.py` — Unmodified original baseline script preserved for reference.
- `velocity_core/` — Modular Python core (`status`, `config`, `paths`, `archive`, `evidence`, `hashing`, `bytecode`, `fingerprints`, `decompiler`, `discovery`, `platforms`, `pipelines`, `distribution`, `ml_beta`).
- `java_analyzer/` — Compiled OW2 ASM 9.11.1 bytecode analyzer (`build/velocity-bytecode-analyzer-2.0.0.jar`).
- `rust_accel/` — Optional PyO3 Rust acceleration crate (built in CI when Rust toolchain is available; Python fallbacks are always active).
- `fingerprint-database/` — Schema v2.0 fingerprint records, validation script, and dataset/model metadata directories.
- `docs/` — Architecture, audit, research, schema, decompiler, ML Beta, security, and platform documentation.
- `tests/` — Unit tests across Phases 1–9 (`24/24` passing on Linux) and benchmark script.

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Baseline Audit](docs/BASELINE_AUDIT.md)
- [Upstream Research](docs/RESEARCH.md)
- [Installation](docs/INSTALLATION.md)
- [Platform Support](docs/PLATFORM_SUPPORT.md)
- [Fingerprint Schema v2.0](docs/FINGERPRINT_SCHEMA.md)
- [Decompiler & Bytecode Engine](docs/DECOMPILER_ENGINE.md)
- [Velocity ML Beta](docs/VELOCITY_ML_BETA.md)
- [Model Training](docs/MODEL_TRAINING.md)
- [Dataset Policy](docs/DATASET_POLICY.md)
- [Database Distribution & Signing](docs/DATABASE_DISTRIBUTION.md)
- [Security Policy](docs/SECURITY.md)
- [Contributing](docs/CONTRIBUTING.md)
- [Changelog](docs/CHANGELOG.md)
- [Feature Checklist](FEATURE_CHECKLIST.md)
