# Platform Support Matrix

Velocity enforces explicit capability honesty: every OS-specific collector reports `completed`, `partially_completed`, `unsupported`, `unavailable`, `insufficient_permissions`, `failed`, or `skipped_by_config`. Unsupported features are never silently omitted or reported as clean.

| Capability | Windows | Linux (Verified in Sandbox) | Android / Termux |
| --- | --- | --- | --- |
| Read-only JAR/archive scanning & zip-bomb guards | Implemented (requires Windows runtime verification) | `IMPLEMENTED_AND_TESTED` | Implemented (requires Android runtime verification) |
| Schema v2.0 fingerprint matching | Implemented (requires Windows runtime verification) | `IMPLEMENTED_AND_TESTED` | Implemented (requires Android runtime verification) |
| OW2 ASM 9.11.1 bytecode analyzer | Requires Java 17+ | `IMPLEMENTED_AND_TESTED` (OpenJDK 17) | Requires Termux OpenJDK 17+ |
| Launcher heuristic discovery | Implemented (Vanilla, Prism, Modrinth, CurseForge, Lunar, Badlion, Feather) | `IMPLEMENTED_AND_TESTED` (unit-tested with synthetic trees) | Implemented (PojavLauncher, FoldCraft, Mojolauncher paths) |
| Live process & JVM inventory | Implemented via PowerShell/CIM (not runtime-tested on Windows here) | `IMPLEMENTED_AND_TESTED` (`/proc/<pid>` read-only) | Limited by Android SELinux/scoped storage (`insufficient_permissions` / `partially_completed`) |
| NTFS USN Journal / ADS / Prefetch / Registry / UserAssist (ROT-13) / Event Logs | Implemented (elevated checks report `insufficient_permissions` when non-admin; requires Windows host testing) | `unsupported` (honestly reported) | `unsupported` (honestly reported) |
| Linux `auditd` / `journald` correlation | `unsupported` | `insufficient_permissions` without root/adm (honestly reported) | `unsupported` |

## Android / Termux Constraints

Android's scoped storage and SELinux policies restrict non-root access to `/proc` entries of other apps and `/Android/data/`. Velocity's `AndroidPlatformCollector` checks path readability explicitly and emits `insufficient_permissions` or `partially_completed` rather than treating unreadable directories as clean.
