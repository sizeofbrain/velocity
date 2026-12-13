# Decompiler & Bytecode Analysis Engine

Velocity combines a compiled OW2 ASM 9.11.1 bytecode analyzer with optional external source decompilers (Vineflower and CFR) and a pure-Python `.class` constant-pool parser.

## Architecture (`velocity_core/decompiler/engine.py`)

1. **Pure-Python Constant-Pool Fallback (`velocity_core/bytecode.py`)**: Runs with zero external dependencies in `flash` mode and whenever a JVM runtime is unavailable. Extracts class names, UTF-8 strings, and basic references.
2. **Compiled OW2 ASM 9.11.1 Analyzer (`java_analyzer/build/velocity-bytecode-analyzer-2.0.0.jar`)**:
   - Invoked read-only via `java -jar` with strict subprocess timeout and memory bounds (`-Xmx256m`).
   - Never loads or executes scanned bytecode (`ClassReader` visits raw bytes only).
   - Extracts class hierarchies, annotations (including Mixin `@Mixin`, `@Inject`, `@Redirect`, `@Overwrite`), method descriptors, `invoke*` call targets, `ldc` string constants, reflection/JNI/network/file-IO indicators, obfuscation metrics (short/non-ASCII identifiers, synthetic/bridge ratios), and per-class parse failures.
   - Verified in sandbox with OpenJDK 17.0.21.1 on real bytecode (`asm-9.11.1.jar`: 41 classes parsed, 0 failed) and malformed `.class` payloads (honestly reported in `failed_classes`).
3. **Optional Source Decompilers (Vineflower 1.12.0+ / CFR 0.152)**:
   - Disabled unless a decompiler JAR path is configured and exists on disk.
   - Output is cached by JAR SHA-256 content hash under the local cache directory.
   - Missing Java runtime or missing decompiler JAR yields `ScanStatus.UNAVAILABLE` rather than silent omission or fake success.
