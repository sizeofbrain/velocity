import codecs
import html
import os
import posixpath
import subprocess
import sys
from typing import Optional, Tuple


def escape_html(value: object) -> str:
    return html.escape(str(value), quote=True)


def decode_userassist_name(encoded_name: str) -> str:
    return codecs.decode(encoded_name, "rot_13")


def validate_archive_entry_path(entry_name: str) -> Tuple[bool, Optional[str]]:
    if not entry_name:
        return False, "empty_entry_name"
    if "\x00" in entry_name:
        return False, "null_byte_in_path"
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return False, "absolute_path_entry"
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        return False, "path_traversal_segment"
    collapsed = posixpath.normpath(normalized)
    if collapsed.startswith("..") or collapsed.startswith("/"):
        return False, "path_traversal_normalized"
    return True, None


def safe_open_path(path: str) -> Tuple[bool, Optional[str]]:
    if not path:
        return False, "Empty path"
    try:
        if os.name == "nt":
            startfile = getattr(os, "startfile", None)
            if startfile is None:
                return False, "os.startfile unavailable"
            startfile(path)
            return True, None
        if sys.platform == "darwin":
            subprocess.Popen(["open", path])
            return True, None
        subprocess.Popen(["xdg-open", path])
        return True, None
    except OSError as exc:
        return False, str(exc)
