from dataclasses import dataclass, field
import json
import math
import re
import struct
import zipfile
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

from .archive import CLASS_MAGIC, SafeArchiveReader
from .config import ArchiveLimits
from .status import Diagnostic, ScanStatus
from .text_fold import fold_text


_SINGLE_LETTER = re.compile(r"^[a-zA-Z]$")
_DIGITS_ONLY = re.compile(r"^[0-9]+$")
_CONFUSION = re.compile(r"^[Il1O0]+$|^_+$")
_FULLWIDTH = re.compile(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")
_WEBHOOK_MARKERS = (
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org/bot",
    "hooks.slack.com/services",
)
_SHELL_MARKERS = (
    "cmd.exe",
    "powershell",
    "-encodedcommand",
    "mshta",
    "certutil",
    "bitsadmin",
    "/bin/sh",
    "bash -c",
)
_OBFUSCATOR_SIGNATURES = {
    "Skidfuscator": ("dev/skidfuscator", "Skidfuscator", "skidfuscator.dev"),
    "Paramorphism": ("Paramorphism", "dev/paramorphism"),
    "Radon": ("ItzSomebody/Radon", "me/itzsomebody/radon"),
    "Bozar": ("vimasig/Bozar", "com/bozar"),
    "Branchlock": ("Branchlock", "branchlock.dev"),
    "Binscure": ("Binscure", "com/binscure"),
    "QProtect": ("QProtect", "mdma.dev/qprotect"),
    "Zelix": ("ZKMFLOW", "ZelixKlassMaster", "com/zelix"),
    "Stringer": ("StringerJavaObfuscator", "com/licel/stringer"),
}


@dataclass
class JarFeatureExtraction:
    target_path: str
    status: ScanStatus
    file_size: int = 0
    entry_count: int = 0
    class_count: int = 0
    malformed_class_count: int = 0
    entropy: float = 0.0
    mod_id: Optional[str] = None
    mod_name: Optional[str] = None
    mod_version: Optional[str] = None
    loader: Optional[str] = None
    packages: List[str] = field(default_factory=list)
    class_names: List[str] = field(default_factory=list)
    mixin_packages: List[str] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    folded_strings: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    manifest_entries: Dict[str, str] = field(default_factory=dict)
    embedded_urls: List[str] = field(default_factory=list)
    api_indicators: List[str] = field(default_factory=list)
    obfuscation_indicators: List[str] = field(default_factory=list)
    native_libraries: List[str] = field(default_factory=list)
    nested_archives: List[str] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)


def parse_class_constant_pool_utf8(raw: bytes) -> Tuple[Optional[List[str]], bool]:
    if len(raw) < 10 or raw[:4] != CLASS_MAGIC:
        return None, False
    pool_count = struct.unpack(">H", raw[8:10])[0]
    idx = 10
    strings: List[str] = []
    i = 1
    while i < pool_count:
        if idx >= len(raw):
            return strings, False
        tag = raw[idx]
        idx += 1
        if tag == 1:
            if idx + 2 > len(raw):
                return strings, False
            length = struct.unpack(">H", raw[idx : idx + 2])[0]
            idx += 2
            if idx + length > len(raw):
                return strings, False
            chunk = raw[idx : idx + length]
            idx += length
            strings.append(chunk.decode("utf-8", errors="replace"))
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            idx += 2
            i += 1
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            idx += 4
            i += 1
        elif tag in (5, 6):
            idx += 8
            i += 2
        elif tag == 15:
            idx += 3
            i += 1
        else:
            return strings, False
    return strings, True


def compute_entropy(raw: bytes) -> float:
    if not raw:
        return 0.0
    counts = Counter(raw)
    total = len(raw)
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)


def extract_jar_features(
    path: str,
    limits: Optional[ArchiveLimits] = None,
    max_classes: int = 100000,
    max_strings: int = 5000,
) -> JarFeatureExtraction:
    reader = SafeArchiveReader(limits=limits)
    inspection = reader.inspect(path)
    out = JarFeatureExtraction(
        target_path=path,
        status=inspection.status,
        diagnostics=list(inspection.diagnostics),
        nested_archives=list(inspection.nested_archives),
    )
    if inspection.status in (ScanStatus.FAILED, ScanStatus.UNAVAILABLE, ScanStatus.INSUFFICIENT_PERMISSIONS):
        return out

    try:
        with open(path, "rb") as fh:
            sample = fh.read(65536)
        out.entropy = round(compute_entropy(sample), 4)
        out.file_size = sum(e.compressed_size for e in inspection.entries if e.depth == 0)
    except OSError as exc:
        out.diagnostics.append(
            Diagnostic("entropy_read_error", "warning", str(exc), target=path, exception_type=type(exc).__name__)
        )

    out.entry_count = len(inspection.entries)
    packages_set: Set[str] = set()
    classes_list: List[str] = []
    strings_set: Set[str] = set()
    folded_set: Set[str] = set()
    urls_set: Set[str] = set()
    api_set: Set[str] = set()
    obf_set: Set[str] = set()
    resources_list: List[str] = []
    natives_list: List[str] = []

    single_letter = 0
    numeric_names = 0
    confusion_names = 0
    non_ascii_names = 0
    single_char_pkg_classes = 0
    fullwidth_hits = 0

    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            if "META-INF/MANIFEST.MF" in names:
                try:
                    raw_mf = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                    for line in raw_mf.splitlines():
                        if ":" in line:
                            k, v = line.split(":", 1)
                            out.manifest_entries[k.strip()] = v.strip()
                except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                    out.diagnostics.append(Diagnostic("manifest_error", "warning", str(exc), target="META-INF/MANIFEST.MF"))

            if "fabric.mod.json" in names:
                out.loader = "fabric"
                try:
                    meta = json.loads(zf.read("fabric.mod.json").decode("utf-8", errors="replace"))
                    out.mod_id = str(meta.get("id", "")).lower() or None
                    out.mod_name = str(meta.get("name", "")) or None
                    out.mod_version = str(meta.get("version", "")) or None
                except (ValueError, OSError, zipfile.BadZipFile) as exc:
                    out.diagnostics.append(Diagnostic("fabric_meta_error", "warning", str(exc), target="fabric.mod.json"))
            elif "quilt.mod.json" in names:
                out.loader = "quilt"
            elif "META-INF/neoforge.mods.toml" in names:
                out.loader = "neoforge"
            elif "META-INF/mods.toml" in names:
                out.loader = "forge"

            class_entries = [e for e in inspection.entries if e.kind == "class" and e.depth == 0]
            out.class_count = len(class_entries)

            for entry in inspection.entries:
                if entry.depth != 0 or entry.kind == "dir":
                    continue
                lower_p = entry.path.lower()
                if lower_p.endswith((".dll", ".so", ".dylib")):
                    natives_list.append(entry.path)
                if "mixin" in lower_p and lower_p.endswith(".json"):
                    try:
                        mx = json.loads(zf.read(entry.path).decode("utf-8", errors="replace"))
                        pkg = mx.get("package")
                        if isinstance(pkg, str) and pkg:
                            out.mixin_packages.append(pkg)
                    except (ValueError, OSError, zipfile.BadZipFile):
                        pass
                if entry.kind != "class":
                    if len(resources_list) < 500:
                        resources_list.append(entry.path)

            for idx, entry in enumerate(class_entries):
                no_ext = entry.path[:-6] if entry.path.lower().endswith(".class") else entry.path
                segs = no_ext.split("/")
                leaf = segs[-1]
                classes_list.append(no_ext)
                if len(segs) > 1:
                    packages_set.add("/".join(segs[:-1]) + "/")
                    if any(len(s) == 1 for s in segs[:-1]):
                        single_char_pkg_classes += 1
                if _SINGLE_LETTER.match(leaf):
                    single_letter += 1
                if _DIGITS_ONLY.match(leaf):
                    numeric_names += 1
                if _CONFUSION.match(leaf):
                    confusion_names += 1
                if any(ord(ch) > 127 for ch in leaf):
                    non_ascii_names += 1

                if idx >= max_classes:
                    continue
                try:
                    raw = zf.read(entry.path)
                except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                    out.diagnostics.append(Diagnostic("class_read_error", "warning", str(exc), target=entry.path))
                    continue
                cp_strings, valid_cp = parse_class_constant_pool_utf8(raw)
                if cp_strings is None or not valid_cp:
                    out.malformed_class_count += 1
                if not cp_strings:
                    continue
                cp_set = set(cp_strings)
                if "java/lang/Runtime" in cp_set and "exec" in cp_set:
                    api_set.add("java.lang.Runtime.exec")
                if "java/lang/ProcessBuilder" in cp_set and "start" in cp_set:
                    api_set.add("java.lang.ProcessBuilder.start")
                if "defineClass" in cp_set or "defineHiddenClass" in cp_set:
                    api_set.add("dynamic_class_definition")
                if "com/sun/tools/attach/VirtualMachine" in cp_set:
                    api_set.add("jvm_attach_api")

                for s in cp_strings:
                    if len(s) < 3:
                        continue
                    if len(strings_set) < max_strings and len(s) <= 200:
                        strings_set.add(s)
                        folded = fold_text(s)
                        if folded != s:
                            folded_set.add(folded)
                    if _FULLWIDTH.search(s):
                        fullwidth_hits += 1
                    low = s.lower()
                    for m in _URL_RE.findall(s):
                        urls_set.add(m)
                    for wh in _WEBHOOK_MARKERS:
                        if wh in low:
                            api_set.add(f"webhook:{wh}")
                    for sh in _SHELL_MARKERS:
                        if sh in low:
                            api_set.add(f"shell:{sh}")
                    for obf_name, needles in _OBFUSCATOR_SIGNATURES.items():
                        if any(n in s for n in needles):
                            obf_set.add(f"obfuscator:{obf_name}")
    except (zipfile.BadZipFile, OSError) as exc:
        out.status = ScanStatus.FAILED
        out.diagnostics.append(Diagnostic("zip_open_failed", "error", str(exc), target=path))
        return out

    if out.class_count >= 5:
        if (numeric_names / out.class_count) >= 0.2:
            obf_set.add(f"numeric_class_names:{numeric_names}/{out.class_count}")
        if (non_ascii_names / out.class_count) >= 0.1:
            obf_set.add(f"non_ascii_class_names:{non_ascii_names}/{out.class_count}")
        if (single_letter / out.class_count) >= 0.15:
            obf_set.add(f"single_letter_classes:{single_letter}/{out.class_count}")
        if (confusion_names / out.class_count) >= 0.05:
            obf_set.add(f"confusion_char_names:{confusion_names}/{out.class_count}")
        if (single_char_pkg_classes / out.class_count) >= 0.25:
            obf_set.add(f"single_char_packages:{single_char_pkg_classes}/{out.class_count}")
    if fullwidth_hits > 0:
        obf_set.add(f"fullwidth_unicode_strings:{fullwidth_hits}")
    if out.malformed_class_count > 0:
        obf_set.add(f"malformed_constant_pools:{out.malformed_class_count}")

    out.packages = sorted(packages_set)
    out.class_names = sorted(classes_list)
    out.strings = sorted(strings_set)
    out.folded_strings = sorted(folded_set)
    out.resources = sorted(resources_list)
    out.embedded_urls = sorted(urls_set)
    out.api_indicators = sorted(api_set)
    out.obfuscation_indicators = sorted(obf_set)
    out.native_libraries = sorted(natives_list)
    return out
