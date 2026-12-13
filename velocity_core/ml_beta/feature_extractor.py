from typing import Dict

from ..bytecode import JarFeatureExtraction


FEATURE_EXTRACTOR_VERSION = "1.0.0"


def extract_ml_features(features: JarFeatureExtraction) -> Dict[str, float]:
    return {
        "file_size_bytes": float(features.file_size),
        "entry_count": float(features.entry_count),
        "class_count": float(features.class_count),
        "malformed_class_count": float(features.malformed_class_count),
        "entropy": float(features.entropy),
        "package_count": float(len(features.packages)),
        "mixin_package_count": float(len(features.mixin_packages)),
        "string_count": float(len(features.strings)),
        "folded_string_count": float(len(features.folded_strings)),
        "embedded_url_count": float(len(features.embedded_urls)),
        "api_indicator_count": float(len(features.api_indicators)),
        "obfuscation_indicator_count": float(len(features.obfuscation_indicators)),
        "native_library_count": float(len(features.native_libraries)),
        "nested_archive_count": float(len(features.nested_archives)),
        "has_fabric_metadata": 1.0 if features.loader == "fabric" else 0.0,
    }
