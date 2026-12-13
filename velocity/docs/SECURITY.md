# Security Policy

## Forensic Safety Guarantees

- **Strict read-only analysis**: Velocity never executes scanned JARs, `.class` files, native libraries (`.dll`/`.so`/`.dylib`), or untrusted scripts.
- **Archive hardening (`SafeArchiveReader`)**: Rejects path-traversal entries (`../`, absolute paths), caps uncompressed size and compression ratios to defeat zip bombs, tracks duplicate ZIP entries, and bounds nested JAR recursion depth.
- **Report XSS protection**: All HTML report fields are escaped with `html.escape(..., quote=True)` to prevent tag and attribute injection from crafted filenames, mod metadata, or bytecode strings.
- **Cryptographic update verification**: Fingerprint database bundles require valid Ed25519 signatures and matching per-file SHA-256 digests before activation.
- **No evasion**: Velocity never attempts to disable or evade antivirus, EDR, Windows Defender, SELinux, or OS permission controls.

## Reporting Vulnerabilities

Report parser crashes, zip-bomb bypasses, signature-verification flaws, or report-rendering XSS issues privately to the repository maintainers with a minimal synthetic reproduction fixture.
