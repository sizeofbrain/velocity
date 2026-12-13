from typing import Any, Dict, List, Tuple
import jsonschema


FINGERPRINT_SCHEMA_V2: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Velocity Fingerprint Schema v2.0",
    "type": "object",
    "required": [
        "schema_version",
        "fingerprint_id",
        "client_family",
        "display_name",
        "hashes",
        "severity",
        "classification",
        "source",
        "fingerprint_revision",
    ],
    "properties": {
        "schema_version": {"type": "string", "const": "2.0"},
        "fingerprint_id": {"type": "string", "minLength": 3, "pattern": "^[a-z0-9._-]+$"},
        "client_family": {"type": "string", "minLength": 1},
        "display_name": {"type": "string", "minLength": 1},
        "description": {"type": "string"},
        "known_versions": {"type": "array", "items": {"type": "string"}},
        "version_aliases": {"type": "array", "items": {"type": "string"}},
        "mc_version_support": {"type": "array", "items": {"type": "string"}},
        "loader_support": {"type": "array", "items": {"type": "string"}},
        "platform_support": {"type": "array", "items": {"type": "string"}},
        "module_names": {"type": "array", "items": {"type": "string"}},
        "known_aliases": {"type": "array", "items": {"type": "string"}},
        "filenames": {"type": "array", "items": {"type": "string"}},
        "filename_patterns": {"type": "array", "items": {"type": "string"}},
        "file_extensions": {"type": "array", "items": {"type": "string"}},
        "hashes": {
            "type": "object",
            "properties": {
                "sha256": {"type": "array", "items": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"}},
                "sha1": {"type": "array", "items": {"type": "string", "pattern": "^[a-fA-F0-9]{40}$"}},
                "sha512": {"type": "array", "items": {"type": "string", "pattern": "^[a-fA-F0-9]{128}$"}},
                "blake3": {"type": "array", "items": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"}},
            },
            "additionalProperties": False,
        },
        "file_sizes": {"type": "array", "items": {"type": "integer", "minimum": 0}},
        "package_signatures": {"type": "array", "items": {"type": "string"}},
        "class_signatures": {"type": "array", "items": {"type": "string"}},
        "method_signatures": {"type": "array", "items": {"type": "string"}},
        "field_signatures": {"type": "array", "items": {"type": "string"}},
        "interface_signatures": {"type": "array", "items": {"type": "string"}},
        "inheritance_signatures": {"type": "array", "items": {"type": "string"}},
        "string_signatures": {"type": "array", "items": {"type": "string"}},
        "resource_signatures": {"type": "array", "items": {"type": "string"}},
        "manifest_signatures": {"type": "array", "items": {"type": "string"}},
        "bytecode_signatures": {"type": "array", "items": {"type": "string"}},
        "instruction_patterns": {"type": "array", "items": {"type": "string"}},
        "api_usage_signatures": {"type": "array", "items": {"type": "string"}},
        "dependency_signatures": {"type": "array", "items": {"type": "string"}},
        "configuration_signatures": {"type": "array", "items": {"type": "string"}},
        "embedded_urls": {"type": "array", "items": {"type": "string"}},
        "network_indicators": {"type": "array", "items": {"type": "string"}},
        "native_library_signatures": {"type": "array", "items": {"type": "string"}},
        "obfuscation_indicators": {"type": "array", "items": {"type": "string"}},
        "transformation_indicators": {"type": "array", "items": {"type": "string"}},
        "archive_structure_signatures": {"type": "array", "items": {"type": "string"}},
        "class_relationship_signatures": {"type": "array", "items": {"type": "string"}},
        "known_modified_derivatives": {"type": "array", "items": {"type": "string"}},
        "known_false_positives": {"type": "array", "items": {"type": "string"}},
        "confidence_rules": {"type": "object"},
        "detection_conditions": {"type": "array", "items": {"type": "string"}},
        "evidence_requirements": {"type": "array", "items": {"type": "string"}},
        "severity": {"type": "string", "enum": ["unknown", "info", "low", "medium", "high", "critical"]},
        "classification": {"type": "string", "enum": ["unverified", "verified", "synthetic_fixture", "deprecated"]},
        "source": {
            "type": "object",
            "required": ["verification_status"],
            "properties": {
                "repository": {"type": "string"},
                "reference_url": {"type": "string"},
                "source_type": {"type": "string"},
                "sample_provenance": {"type": "string"},
                "verification_status": {
                    "type": "string",
                    "enum": ["unverified", "verified", "synthetic_fixture", "disputed"],
                },
            },
        },
        "first_seen": {"type": ["string", "null"]},
        "last_verified": {"type": ["string", "null"]},
        "fingerprint_revision": {"type": "integer", "minimum": 1},
        "minimum_analyzer_version": {"type": "string"},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": False,
}


def validate_fingerprint_record(record: Dict[str, Any]) -> Tuple[bool, List[str]]:
    validator = jsonschema.Draft202012Validator(FINGERPRINT_SCHEMA_V2)
    errors = sorted(validator.iter_errors(record), key=lambda e: list(e.path))
    if not errors:
        return True, []
    return False, [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors]
