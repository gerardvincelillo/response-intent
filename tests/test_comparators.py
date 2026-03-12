from response_intent.comparators import body_similarity, pairwise_size_ratios, size_ratio
from response_intent.models import ResponseRecord


def test_size_ratio():
    assert size_ratio(100, 50) == 2
    assert size_ratio(0, 100) == float("inf")


def test_body_similarity_differs():
    close = body_similarity("hello world", "hello world!")
    far = body_similarity("hello world", "ZXCV1234")
    assert close > far


def test_pairwise_size_ratios_respects_max_pairs():
    records = [
        ResponseRecord(url="https://example.com/1", size=10),
        ResponseRecord(url="https://example.com/2", size=20),
        ResponseRecord(url="https://example.com/3", size=30),
        ResponseRecord(url="https://example.com/4", size=40),
    ]
    pairs = pairwise_size_ratios(records, max_pairs=2)
    assert len(pairs) == 2
