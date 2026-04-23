"""Configuration loading for PII-Shield."""

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import List


@dataclass(frozen=True)
class AppConfig:
    entropy_threshold: float = 4.0
    include_globs: List[str] = field(default_factory=lambda: ["*.log", "*.txt", "*.json", "*.ndjson"])
    exclude_globs: List[str] = field(default_factory=lambda: [".git/*", ".venv/*", "__pycache__/*"])
    max_file_size_bytes: int = 2_000_000


def _load_json_file(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_config(path: str | None) -> AppConfig:
    if not path:
        return AppConfig()
    payload = _load_json_file(Path(path))
    return AppConfig(
        entropy_threshold=float(payload.get("entropy_threshold", 4.0)),
        include_globs=list(payload.get("include_globs", AppConfig().include_globs)),
        exclude_globs=list(payload.get("exclude_globs", AppConfig().exclude_globs)),
        max_file_size_bytes=int(payload.get("max_file_size_bytes", 2_000_000)),
    )
