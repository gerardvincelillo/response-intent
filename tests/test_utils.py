from pathlib import Path

import pytest

from response_intent.utils import load_urls_from_file, parse_header_options


def test_load_urls_from_file_deduplicates(tmp_path: Path):
    target = tmp_path / "urls.txt"
    target.write_text("https://example.com/a\nhttps://example.com/a\n# skip\nhttps://example.com/b\n", encoding="utf-8")

    assert load_urls_from_file(target) == ["https://example.com/a", "https://example.com/b"]


def test_parse_header_options_success():
    headers = parse_header_options(["User-Agent: ResponseIntent/1.0", "X-Test: abc"])
    assert headers["User-Agent"] == "ResponseIntent/1.0"
    assert headers["X-Test"] == "abc"


def test_parse_header_options_invalid():
    with pytest.raises(ValueError):
        parse_header_options(["BrokenHeader"])