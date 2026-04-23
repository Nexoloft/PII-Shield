"""Filesystem scanner utilities."""

from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import List

from .redactor import RedactionResult, Redactor


@dataclass(frozen=True)
class FileScanResult:
    path: str
    result: RedactionResult


def _is_excluded(relative_path: str, exclude_globs: List[str]) -> bool:
    return any(fnmatch(relative_path, pattern) for pattern in exclude_globs)


def _is_included(relative_path: str, include_globs: List[str]) -> bool:
    return any(fnmatch(relative_path, pattern) for pattern in include_globs)


def scan_directory(
    directory: str,
    redactor: Redactor,
    include_globs: List[str],
    exclude_globs: List[str],
    max_file_size_bytes: int,
) -> List[FileScanResult]:
    root = Path(directory)
    results: List[FileScanResult] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if _is_excluded(relative, exclude_globs):
            continue
        if include_globs and not _is_included(relative, include_globs):
            continue
        if path.stat().st_size > max_file_size_bytes:
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        result = redactor.scrub(text)
        if result.detections:
            results.append(FileScanResult(path=str(path), result=result))
    return results
