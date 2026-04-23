"""Validation and scoring helpers."""

from collections import Counter
import math


def normalize_digits(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def is_luhn_valid(number: str) -> bool:
    digits = normalize_digits(number)
    if not digits or len(digits) < 13 or len(digits) > 19:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, char in enumerate(reverse_digits):
        n = int(char)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
