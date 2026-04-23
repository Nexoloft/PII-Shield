"""Text redaction orchestrator."""

from dataclasses import dataclass
from typing import List

from .detectors import Detection, detect


@dataclass(frozen=True)
class RedactionResult:
    original_text: str
    redacted_text: str
    detections: List[Detection]


class Redactor:
    def __init__(self, entropy_threshold: float = 4.0) -> None:
        self.entropy_threshold = entropy_threshold

    def scan(self, text: str) -> List[Detection]:
        return detect(text, entropy_threshold=self.entropy_threshold)

    def scrub(self, text: str) -> RedactionResult:
        detections = self.scan(text)
        redacted = text
        for hit in sorted(detections, key=lambda d: d.start, reverse=True):
            redacted = redacted[: hit.start] + f"<{hit.label}>" + redacted[hit.end :]
        return RedactionResult(original_text=text, redacted_text=redacted, detections=detections)
