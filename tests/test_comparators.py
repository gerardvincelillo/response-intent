from response_intent.comparators import body_similarity, size_ratio


def test_size_ratio():
    assert size_ratio(100, 50) == 2
    assert size_ratio(0, 100) == float("inf")


def test_body_similarity_differs():
    close = body_similarity("hello world", "hello world!")
    far = body_similarity("hello world", "ZXCV1234")
    assert close > far