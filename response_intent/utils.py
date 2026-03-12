from __future__ import annotations

from pathlib import Path

SENSITIVE_KEYWORDS = {
    "admin",
    "account",
    "internal",
    "private",
    "debug",
    "user",
    "token",
    "auth",
    "password",
    "config",
}

ENUMERATION_PARAMS = {"id", "user_id", "account_id", "uid", "gid"}


def load_urls_from_file(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    urls: list[str] = []
    seen: set[str] = set()
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            continue
        seen.add(line)
        urls.append(line)
    return urls


def path_keywords(url: str) -> set[str]:
    lower_url = url.lower()
    return {keyword for keyword in SENSITIVE_KEYWORDS if keyword in lower_url}


def has_enumeration_parameter(url: str) -> bool:
    lowered = url.lower()
    return any(f"{param}=" in lowered for param in ENUMERATION_PARAMS)


def parse_header_options(values: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for value in values:
        if ":" not in value:
            raise ValueError(f"Invalid header format: {value!r}. Use 'Header-Name: Value'.")
        name, raw_val = value.split(":", maxsplit=1)
        key = name.strip()
        normalized_val = raw_val.strip()
        if not key or not normalized_val:
            raise ValueError(f"Invalid header format: {value!r}. Use 'Header-Name: Value'.")
        headers[key] = normalized_val
    return headers
