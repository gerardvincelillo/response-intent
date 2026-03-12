from __future__ import annotations

from difflib import SequenceMatcher
from itertools import combinations
from itertools import islice

from response_intent.models import ResponseRecord


def body_similarity(left: str, right: str) -> float:
    return SequenceMatcher(None, left, right).ratio()


def pairwise_similarities(
    records: list[ResponseRecord],
    max_pairs: int = 5000,
) -> list[tuple[ResponseRecord, ResponseRecord, float]]:
    pairs: list[tuple[ResponseRecord, ResponseRecord, float]] = []
    valid = [record for record in records if not record.error]
    for left, right in islice(combinations(valid, 2), max_pairs):
        if left.body_hash and left.body_hash == right.body_hash:
            similarity = 1.0
        else:
            similarity = body_similarity(left.body, right.body)
        pairs.append((left, right, similarity))
    return pairs


def size_ratio(a: int, b: int) -> float:
    if a == 0 or b == 0:
        return float("inf") if (a == 0) ^ (b == 0) else 1.0
    larger = max(a, b)
    smaller = min(a, b)
    return larger / smaller


def pairwise_size_ratios(
    records: list[ResponseRecord],
    max_pairs: int = 5000,
) -> list[tuple[ResponseRecord, ResponseRecord, float]]:
    pairs: list[tuple[ResponseRecord, ResponseRecord, float]] = []
    valid = [record for record in records if not record.error]
    for left, right in islice(combinations(valid, 2), max_pairs):
        pairs.append((left, right, size_ratio(left.size, right.size)))
    return pairs
