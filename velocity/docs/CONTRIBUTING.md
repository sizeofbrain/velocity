# Contributing to Velocity

## Development Guidelines

1. **Zero fabricated data**: Never commit invented fingerprints, fake benchmarks, or unverified test claims. Mark synthetic test fixtures with `"is_synthetic": true`.
2. **Capability honesty**: Any platform collector or optional tool integration must return an explicit `ScanStatus` (`unsupported`, `unavailable`, `insufficient_permissions`, `failed`) rather than silently succeeding.
3. **Run all checks before opening a PR**:

```bash
python3 -m unittest discover -s tests -v
python3 fingerprint-database/validation/validate_db.py
python3 velocity_cli.py capabilities
```

4. **Fingerprint PRs**: Add Schema v2.0 JSON records under `fingerprint-database/fingerprints/`, include provenance and false-positive exclusions, and never upload raw binaries.
5. **Code style**: Keep code modular, typed, and free of silent `except Exception: pass` blocks.
