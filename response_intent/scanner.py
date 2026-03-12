from __future__ import annotations

import asyncio
import time

import httpx

from response_intent.models import ResponseRecord


async def _fetch_one(client: httpx.AsyncClient, url: str) -> ResponseRecord:
    start = time.perf_counter()
    try:
        response = await client.get(url)
        elapsed_ms = (time.perf_counter() - start) * 1000
        body = response.text
        headers = {k.lower(): v for k, v in response.headers.items()}
        return ResponseRecord(
            url=url,
            status_code=response.status_code,
            headers=headers,
            body=body,
            size=len(response.content),
            elapsed_ms=round(elapsed_ms, 2),
        )
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = (time.perf_counter() - start) * 1000
        return ResponseRecord(
            url=url,
            error=str(exc),
            elapsed_ms=round(elapsed_ms, 2),
        )


async def scan_urls(urls: list[str], timeout: float) -> list[ResponseRecord]:
    limits = httpx.Limits(max_connections=20, max_keepalive_connections=10)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, limits=limits) as client:
        tasks = [_fetch_one(client, url) for url in urls]
        return await asyncio.gather(*tasks)