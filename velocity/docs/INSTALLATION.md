# Installation & Setup

## Requirements

- **Python**: 3.11+ (tested on Python 3.11.2)
- **Python packages**: `jsonschema>=4.18`, `cryptography>=38.0` (standard library handles all other core features)
- **Java (optional, recommended for `pro` mode)**: OpenJDK 17+ to execute `java_analyzer/build/velocity-bytecode-analyzer-2.0.0.jar` (OW2 ASM 9.11.1) and Vineflower 1.12.0+
- **Optional Decompilers**: Vineflower JAR (`vineflower-1.12.0.jar`) or CFR JAR (`cfr-0.152.jar`) placed in a local tools directory and passed via configuration
- **Optional Rust Acceleration**: Rust 1.89+ and `maturin` to compile `rust_accel/` (not required; pure-Python fallbacks are always active)

## Quick Installation

```bash
cd velocity_project
python3 -m pip install -e .
```

If installing without editable mode, ensure `jsonschema` and `cryptography` are present:

```bash
python3 -m pip install jsonschema cryptography
```

## Verifying the Installation

```bash
python3 velocity_cli.py capabilities
python3 -m unittest discover -s tests -v
python3 fingerprint-database/validation/validate_db.py
```

## Building the Java ASM Analyzer from Source

A prebuilt JAR is included at `java_analyzer/build/velocity-bytecode-analyzer-2.0.0.jar`. To rebuild with Maven on a host with internet access to Maven Central:

```bash
cd java_analyzer
mvn -B package
```

Or compile directly with `javac` against `java_analyzer/libs/asm-9.11.1.jar`.
