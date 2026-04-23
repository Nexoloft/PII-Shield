"""Detectors for PII and secrets."""

from dataclasses import dataclass
import re
from typing import Iterable, List, Sequence, Tuple

from .validators import is_luhn_valid, shannon_entropy


@dataclass(frozen=True)
class Detection:
    start: int
    end: int
    label: str
    value: str
    score: float | None = None


_CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_PATTERN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b")
_TXDL_PATTERN = re.compile(r"\b(?:TXDL[-:\s]*)\d{8}\b", re.IGNORECASE)
_AWS_KEY_PATTERN = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB_TOKEN_PATTERN = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b")
_BEARER_PATTERN = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b", re.IGNORECASE)
_HIGH_ENTROPY_CANDIDATE = re.compile(r"\b[A-Za-z0-9+/=_-]{20,}\b")


def _iter_valid_credit_cards(text: str) -> Iterable[Detection]:
    for match in _CARD_PATTERN.finditer(text):
        token = match.group(0)
        if is_luhn_valid(token):
            yield Detection(match.start(), match.end(), "CREDIT_CARD_NUMBER", token)


def _iter_regex_matches(text: str, pattern: re.Pattern, label: str) -> Iterable[Detection]:
    for match in pattern.finditer(text):
        yield Detection(match.start(), match.end(), label, match.group(0))


def _merge_spans(detections: Sequence[Detection]) -> List[Detection]:
    ordered = sorted(detections, key=lambda d: (d.start, -(d.end - d.start)))
    merged: List[Detection] = []
    for item in ordered:
        if not merged:
            merged.append(item)
            continue
        prev = merged[-1]
        if item.start < prev.end:
            prev_len = prev.end - prev.start
            item_len = item.end - item.start
            if item_len > prev_len:
                merged[-1] = item
            continue
        merged.append(item)
    return merged


def _overlaps(existing: Sequence[Detection], start: int, end: int) -> bool:
    for item in existing:
        if not (end <= item.start or start >= item.end):
            return True
    return False


def detect(text: str, entropy_threshold: float = 4.0) -> List[Detection]:
    detections: List[Detection] = []
    detections.extend(_iter_valid_credit_cards(text))
    detections.extend(_iter_regex_matches(text, _SSN_PATTERN, "US_SSN"))
    detections.extend(_iter_regex_matches(text, _TXDL_PATTERN, "TX_DRIVER_LICENSE"))
    detections.extend(_iter_regex_matches(text, _AWS_KEY_PATTERN, "AWS_ACCESS_KEY"))
    detections.extend(_iter_regex_matches(text, _GITHUB_TOKEN_PATTERN, "GITHUB_TOKEN"))
    detections.extend(_iter_regex_matches(text, _BEARER_PATTERN, "BEARER_TOKEN"))

    merged = _merge_spans(detections)
    for match in _HIGH_ENTROPY_CANDIDATE.finditer(text):
        token = match.group(0)
        if _overlaps(merged, match.start(), match.end()):
            continue
        entropy = shannon_entropy(token)
        if entropy >= entropy_threshold:
            merged.append(
                Detection(
                    start=match.start(),
                    end=match.end(),
                    label="HIGH_ENTROPY_SECRET",
                    value=token,
                    score=round(entropy, 3),
                )
            )
    return _merge_spans(merged)
