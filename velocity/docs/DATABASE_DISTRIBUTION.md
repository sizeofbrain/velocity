# Database Distribution, Signing & Rollback

Velocity distributes fingerprint database bundles as signed archives verified offline by `velocity_core/distribution/updater.py`.

## Verification Flow

1. **Ed25519 Signature Check**: The bundle manifest JSON is verified against a pinned maintainer Ed25519 public key using `cryptography.hazmat.primitives.asymmetric.ed25519`. Any tampered manifest or invalid signature aborts the update immediately.
2. **Per-File SHA-256 Verification**: Every file listed in the signed manifest is hashed and verified against its declared SHA-256 digest before staging.
3. **Schema v2.0 Validation**: All fingerprint JSON files are validated against Schema v2.0 prior to activation.
4. **Atomic Swap & Rollback**: The previous active database directory is snapshotted to a backup path before activation. If verification fails or the user requests rollback, the previous verified revision is restored atomically.

## Community Submissions

`build_redacted_submission()` exports a privacy-sanitized JSON payload containing only archive hashes, structural bytecode metrics, and normalized indicators—stripping local user paths and host identifiers.
