# Velocity Baseline Audit (Phase 0)

Date: 2026-12-13  
Audited environment: Linux (Debian 12, x86_64), Python 3.11.2, OpenJDK 17.0.21.1, Maven, Git.  
Unavailable in this environment: `rustc`/`cargo`, `pytest`, `psutil`, `lightgbm`, `scikit-learn`, `xgboost`, `torch`, Windows OS runtime.

## 1. Existing Repository / Uploaded File Inventory

Only three files were provided in the workspace input (no existing `pyproject.toml`, `requirements.txt`, `tests/`, `data/`, `presets/`, `ui/`, or `.github/` directory was present):

| File | Lines | Size | Role |
|---|---:|---:|---|
| `velocity.py` | 3,754 | 161,029 B | Monolithic single-file CLI/REPL scanner (131 functions, 1 class `ScanResult`). |
| `MeowModAnalyzer.ps1 (1).txt` | 3,884 | 180,508 B | Reference PowerShell/C# Minecraft mod analyzer (ZipTree, ClassFile, TextFold, ModScan, JarAnalysis, Modrinth bulk API, JVM/handle inspection). |
| `VELOCITY_MASTER_GEMINI_PROMPT.md` | 980 | 29,920 B | Engineering specification for the Velocity rebuild. |

## 2. Verified Current Features in `velocity.py`

1. **Syntax & Import**: `python3 -m py_compile velocity.py` passes cleanly. Module import time measured at `12.98 ms`.
2. **Data & Preset Bootstrapping** (`ensure_data_files`, `load_data`, `load_active_preset`): Auto-creates `data/`, `data/defaults/`, `presets/{default,defaultflash,defaultpro,defaultmax}/`, and `structure_fingerprints.json` on startup with schema version `3`.
3. **JAR Static Inspection** (`analyze_jar`, `extract_utf8_constants`, `extract_printable_fallback`, `is_cheat_config_json`):
   - Parses Java `.class` constant pool UTF-8 entries (`0xCAFEBABE`), with ASCII printable fallback.
   - Reads `fabric.mod.json`, mixin `.json` package declarations, and internal config files.
   - Scores against 18 embedded `client_profiles` and `default_strings`.
   - Computes SHA-1 and SHA-256 hashes; performs online Modrinth `v2/version_file` lookup.
   - Baseline synthetic clean JAR test: `verdict=CLEAN`, `classes=1`, runtime `841.57 ms` (dominated by blocking Modrinth HTTP call).
4. **Scan Modes & REPL Commands** (`repl`):
   - `/flash [path]`: Log scan -> Config scan -> JAR scanner -> DNS cache -> Process scan.
   - `/pro [path]`: Paranoid JAR scan across launcher roots + all Windows drives (`A:\`–`Z:\`), plus registry, prefetch, DNS, process.
   - `/max [path]`: Extends `/pro` with Recycle Bin, other user profiles, Downloads/Desktop archives, resourcepacks/shaderpacks, scheduled tasks, report diff, Documents/Temp sweeps, JAR entropy, BAM, UserAssist, hosts file, startup folders, JVM env vars, file age anomaly, and auto-HTML dashboard.
   - `/live` / `/livescan`: Read-only `psutil` inspection of running Minecraft Java processes (loaded DLLs from Temp, active inet connections + reverse DNS, disk instance correlation).
   - Utility commands: `/inspect`, `/find`, `/open`, `/whitelist`, `/history`, `/elevate`, `/stats`, `/dashboard`, `/source`, `/preset`, `/path`, `/strings`, `/ghost`, `/seeterminal`, `/report`, `/window`, `/clear`, `/help`, `/exit`.
5. **Reporting**: Saves JSON reports to `~/Desktop/velocity_report_<timestamp>.json` and generates a static HTML dashboard in `ui/dashboard_<timestamp>.html`.

## 3. Verified Bugs, Security Issues & Reliability Risks

### Critical Bugs
1. **Infinite Recursion in `xopen(path)` (`velocity.py:449-458`)**: On Windows (`os.name == "nt"`), `xopen(path)` calls `xopen(path)` instead of `os.startfile(path)`. The resulting `RecursionError` is silently swallowed by `except Exception: pass`, breaking `/open`, `/find`, `/path explorer`, `/report`, and `/source open` on Windows.
2. **Broken UserAssist Decoding (`velocity.py:2515`)**: Uses `b ^ 0x13` (XOR 19) instead of **ROT-13** (`codecs.decode(vname, "rot_13")`). Windows UserAssist keys are ROT-13 encoded; XOR `0x13` produces corrupted text and never matches keywords.
3. **Global State Typo in REPL Error Handler (`velocity.py:3731`)**: Assigns `SCAN_RUNNING_FIX = False` instead of resetting `SCAN_RUNNING = False`, leaving `SCAN_RUNNING` stuck `True` after an unhandled exception.
4. **Double Full-System JAR Scan in `/max` (`velocity.py:2686-2745`)**: `/max` runs `analyze_jar(..., paranoid=True)` on every JAR in `all_jars`, then calls `deep_string_scan_all_jars(all_jars)` which scans every JAR in `all_jars` a second time.

### Security & Forensic Integrity Risks
5. **Silent Error Swallowing**: AST audit found **85 broad `except Exception` handlers** and **40 silent `except: pass/continue` blocks**. Unavailable permissions, missing tools, corrupt JARs, and network failures are silently ignored or reported as clean.
6. **Legit Mod-ID Bypass (`velocity.py:1430`)**: In non-paranoid mode, if `fabric.mod.json` declares an ID in `known_legit_mod_ids` (e.g., `"sodium"`) and the package is not in `spoof_mod_ids`, `analyze_jar` returns `CLEAN` immediately without scanning any classes or verifying the hash.
7. **No Archive Safety Limits**: No zip-bomb protection (uncompressed size budget, entry count cap, compression ratio guard), no path traversal validation, no nested archive (`META-INF/jars/*.jar`) inspection, and no detection of duplicate ZIP entries or extra local headers.
8. **Uncontrolled Self-Mutation During Scans**: `record_bad_hash` and `learn_structure` automatically persist detections into `data/known_bad_hashes.json` and `data/structure_fingerprints.json` without provenance or user confirmation, creating false-positive poisoning risk.
9. **HTML Injection / XSS in Dashboard (`velocity.py:3542`)**: `esc()` only escapes `<` and `>`, leaving `&`, `"`, and `'` unescaped in HTML attributes and text.
10. **Unclosed File Handles**: Multiple calls use `open(...).read()` and `json.dump(..., open(..., "w"))` without `with` context managers.
11. **Mandatory Online Network Calls**: `query_modrinth` performs 2 synchronous HTTP calls per JAR with no offline mode, no bulk `/v2/version_files` batching, and no SHA-512 verification.

### Platform & UX Issues
12. **Hardcoded Windows Assumptions**: `os.path.expandvars(r"%APPDATA%\.minecraft")`, `C:\Windows\Prefetch`, `C:\Windows\System32\drivers\etc\hosts`, `ipconfig /displaydns`, `schtasks`, `CDEFGH` drive loops, and `winreg` fail or return literal `%APPDATA%` paths on Linux/macOS without reporting `UNSUPPORTED`.
13. **Dead / Stale UI References**: `/admin` prints `restricted` with no implementation; `cmd_dashboard` references a nonexistent `/efficient` command.

## 4. Baseline Test Results

| Check | Command | Actual Result |
|---|---|---|
| Syntax check | `python3 -m py_compile velocity.py` | PASS (`exit 0`) |
| Module import time | `importlib` load of `velocity.py` | `12.98 ms` |
| Synthetic clean JAR scan | `analyze_jar(sample_clean.jar, paranoid=False)` | `verdict=CLEAN`, `classes=1`, `841.57 ms` (blocked on Modrinth HTTP) |
| Existing unit tests | None present in uploaded files | NOT_PRESENT |

## 5. Migration Plan

- **Phase 0 (Done)**: Audit `velocity.py`, document findings in `docs/BASELINE_AUDIT.md`, record verified upstream research in `docs/RESEARCH.md`, create `FEATURE_CHECKLIST.md`.
- **Phase 1 (Current)**: Stabilize critical bugs (`xopen`, UserAssist ROT-13, `SCAN_RUNNING`, HTML escaping, context managers), introduce `velocity_core` foundation (`ScanStatus`, validated config with ML disabled by default, safe cross-platform paths, zip-bomb-safe `SafeArchiveReader`, `TextFold`), and add deterministic `unittest` suite.
- **Phase 2**: Modular architecture migration — shared evidence model, plugin interfaces, separate `flash`, `pro`, `live` pipelines, unified CLI/REPL bridge.
- **Phase 3**: Expandable Fingerprint Intelligence v2.0 JSON Schema, extractors, deterministic matching classifications, and provenance validation.
- **Phase 4**: Java `DecompilerEngine` integrating OW2 ASM `9.11.1`, Vineflower `1.12.0`, and CFR `0.152` (with Maven/Java 17 verification).
- **Phase 5**: Multi-launcher Minecraft discovery across Windows/Linux/macOS/Android layouts.
- **Phase 6–7**: Read-only Windows forensic adapters + honest Linux/Android platform capability adapters.
- **Phase 8**: GitHub read-only signed fingerprint/model distribution + rollback + issue/PR submission generator.
- **Phase 9**: Optional Velocity ML Beta (disabled by default, separate module boundary, feedback & controlled training pipeline).
- **Phase 10–11**: Real GitHub Actions workflows (CI, database validation, ML evaluation, releases), benchmarks, packaging, and final verification matrix.
