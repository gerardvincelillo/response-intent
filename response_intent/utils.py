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
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        urls.append(line)
    return urls


def path_keywords(url: str) -> set[str]:
    lower_url = url.lower()
    return {keyword for keyword in SENSITIVE_KEYWORDS if keyword in lower_url}


def has_enumeration_parameter(url: str) -> bool:
    lowered = url.lower()
    return any(f"{param}=" in lowered for param in ENUMERATION_PARAMS)