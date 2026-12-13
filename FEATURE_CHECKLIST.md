# Velocity Feature & Verification Checklist

Tracks implementation, Linux/sandbox verification, Windows/Android runtime verification, and CLI wiring separately.

| Phase / Feature | Implemented | Linux Tested | Windows / Android Tested | CLI Wired | Status |
| --- | --- | --- | --- | --- | --- |
| Phase 0: Baseline Audit & Upstream Research (`docs/BASELINE_AUDIT.md`, `docs/RESEARCH.md`) | Yes | Yes | N/A | N/A | `IMPLEMENTED_AND_TESTED` |
| Phase 1: Legacy `velocity.py` 6 Critical Bug Fixes + `legacy/velocity.py` Archive | Yes | Yes (`py_compile` + unit tests) | Not run on Windows host | Yes (`velocity.py`) | `IMPLEMENTED_AND_TESTED` (Linux) / Windows runtime pending |
| Phase 1: Core Foundation (`status`, `config`, `paths`, `text_fold`, `archive`) | Yes | Yes (`11/11` tests) | Not run on Windows/Android | Yes | `IMPLEMENTED_AND_TESTED` |
| Phase 2: Pipelines (`flash`, `pro`, `live`), Evidence, JSON & Escaped HTML Reports | Yes | Yes (`2/2` tests + CLI run) | Not run on Windows/Android | Yes (`velocity_cli.py`) | `IMPLEMENTED_AND_TESTED` |
| Phase 3: Fingerprint Schema v2.0 + 9-Tier `FingerprintMatcher` + `validate_db.py` | Yes | Yes (`2/2` tests + validator) | N/A | Yes | `IMPLEMENTED_AND_TESTED` |
| Phase 4: Compiled OW2 ASM 9.11.1 Bytecode Analyzer + `DecompilerEngine` | Yes | Yes (`2/2` tests + `asm-9.11.1.jar` smoke test) | Not run on Windows/Android | Yes (`pro` mode) | `IMPLEMENTED_AND_TESTED` |
| Phase 4: External Vineflower / CFR JAR Invocation | Yes (adapter & cache) | Fallback/unavailable path tested; external JARs not bundled | Not run | Yes (via config) | `IMPLEMENTED_BUT_NOT_FULLY_TESTED` |
| Phase 5: Heuristic Launcher Discovery (`discovery/launchers.py`) | Yes | Yes (synthetic Prism/Modrinth trees) | Not run on live Windows/Android launchers | Yes (`pro`/`live`) | `IMPLEMENTED_AND_TESTED` (synthetic) |
| Phase 5: Linux Platform Collector (`platforms/linux.py`) | Yes | Yes (`capabilities` + unit test) | N/A | Yes (`live`, `capabilities`) | `IMPLEMENTED_AND_TESTED` |
| Phase 5: Windows Platform Collector (`platforms/windows.py`) | Yes | Capability-honesty unit test only | Not run on Windows host | Yes | `IMPLEMENTED_BUT_NOT_FULLY_TESTED` |
| Phase 5: Android/Termux Platform Collector (`platforms/android.py`) | Yes | Capability-honesty unit test only | Not run on Android device | Yes | `IMPLEMENTED_BUT_NOT_FULLY_TESTED` |
| Phase 6/7: Optional Rust PyO3 Accelerator (`rust_accel/`) | Yes (source + CI) | Not compiled (`rustc`/`cargo` absent in sandbox) | CI only | Optional fallback | `IMPLEMENTED_BUT_NOT_FULLY_TESTED` |
| Phase 8: Ed25519 Signed DB Updater, Rollback & Redacted Submission | Yes | Yes (`2/2` tests) | N/A | Yes (`db-update`) | `IMPLEMENTED_AND_TESTED` |
| Phase 9: Velocity ML Beta (Disabled by Default, Feature Extractor, Gated Runtime, Feedback/Leakage) | Yes | Yes (`3/3` tests) | N/A | Yes (opt-in flag) | `IMPLEMENTED_AND_TESTED` |
| Phase 9: Trained Production ML Model Weights | No (requires real audited dataset & ML libs) | N/A | N/A | N/A | `NOT_IMPLEMENTED` |
| Phase 10: GitHub Actions Workflows (`ci.yml`, `fingerprint-db.yml`, `ml-evaluation.yml`, `release.yml`) | Yes | Validated YAML syntax; live GitHub runner execution pending | CI only | N/A | `IMPLEMENTED_BUT_NOT_FULLY_TESTED` |
