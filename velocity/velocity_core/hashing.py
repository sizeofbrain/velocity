from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, Iterable, List, Optional


try:
    import blake3 as _blake3_mod
    HAS_BLAKE3 = True
except ImportError:
    _blake3_mod = None
    HAS_BLAKE3 = False


@dataclass(frozen=True)
class FileHashes:
    path: str
    size: int
    mtime_ns: int
    sha256: str
    sha1: str
    sha512: str
    blake3: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "sha512": self.sha512,
            "blake3": self.blake3,
        }


def compute_file_hashes(path: str) -> FileHashes:
    st = os.stat(path)
    h256 = hashlib.sha256()
    h1 = hashlib.sha1()
    h512 = hashlib.sha512()
    hb3 = _blake3_mod.blake3() if HAS_BLAKE3 else None
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 16)
            if not chunk:
                break
            h256.update(chunk)
            h1.update(chunk)
            h512.update(chunk)
            if hb3 is not None:
                hb3.update(chunk)
    return FileHashes(
        path=path,
        size=st.st_size,
        mtime_ns=st.st_mtime_ns,
        sha256=h256.hexdigest(),
        sha1=h1.hexdigest(),
        sha512=h512.hexdigest(),
        blake3=hb3.hexdigest() if hb3 is not None else None,
    )


class ContentHashCache:
    def __init__(self, cache_path: Optional[Path] = None) -> None:
        self.cache_path = cache_path
        self._entries: Dict[str, Dict[str, object]] = {}
        if cache_path and cache_path.is_file():
            try:
                raw = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._entries = raw
            except (OSError, json.JSONDecodeError):
                self._entries = {}

    def get(self, path: str) -> Optional[FileHashes]:
        entry = self._entries.get(path)
        if not entry:
            return None
        try:
            st = os.stat(path)
        except OSError:
            return None
        if entry.get("size") == st.st_size and entry.get("mtime_ns") == st.st_mtime_ns:
            return FileHashes(
                path=path,
                size=int(entry["size"]),
                mtime_ns=int(entry["mtime_ns"]),
                sha256=str(entry["sha256"]),
                sha1=str(entry["sha1"]),
                sha512=str(entry["sha512"]),
                blake3=entry.get("blake3"),
            )
        return None

    def put(self, hashes: FileHashes) -> None:
        self._entries[hashes.path] = hashes.to_dict()

    def save(self) -> None:
        if not self.cache_path:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.cache_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(self._entries, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.cache_path)


def hash_files_parallel(
    paths: Iterable[str],
    max_workers: int = 4,
    cache: Optional[ContentHashCache] = None,
) -> Dict[str, Optional[FileHashes]]:
    path_list: List[str] = list(dict.fromkeys(paths))
    results: Dict[str, Optional[FileHashes]] = {}
    to_compute: List[str] = []

    for p in path_list:
        if cache is not None:
            cached = cache.get(p)
            if cached is not None:
                results[p] = cached
                continue
        to_compute.append(p)

    if to_compute:
        workers = max(1, min(max_workers, len(to_compute)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {pool.submit(compute_file_hashes, p): p for p in to_compute}
            for fut in as_completed(future_map):
                p = future_map[fut]
                try:
                    fh = fut.result()
                    results[p] = fh
                    if cache is not None:
                        cache.put(fh)
                except OSError:
                    results[p] = None

    if cache is not None and to_compute:
        cache.save()

    return results
