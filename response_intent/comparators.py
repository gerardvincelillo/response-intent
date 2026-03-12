from __future__ import annotations

from difflib import SequenceMatcher
from itertools import combinations

from response_intent.models import ResponseRecord


def body_similarity(left: str, right: str) -> float:
    return SequenceMatcher(None, left, right).ratio()


def pairwise_similarities(records: list[ResponseRecord]) -> list[tuple[ResponseRecord, ResponseRecord, float]]:
    pairs: list[tuple[ResponseRecord, ResponseRecord, float]] = []
    valid = [record for record in records if not record.error]
    for left, right in combinations(valid, 2):
        pairs.append((left, right, body_similarity(left.body, right.body)))
    return pairs


def size_ratio(a: int, b: int) -> float:
    if a == 0 or b == 0:
        return float("inf") if (a == 0) ^ (b == 0) else 1.0
    larger = max(a, b)
    smaller = min(a, b)
    return larger / smaller


def pairwise_size_ratios(records: list[ResponseRecord]) -> list[tuple[ResponseRecord, ResponseRecord, float]]:
    pairs: list[tuple[ResponseRecord, ResponseRecord, float]] = []
    valid = [record for record in records if not record.error]
    for left, right in combinations(valid, 2):
        pairs.append((left, right, size_ratio(left.size, right.size)))
    return pairs