from __future__ import annotations

import asyncio
import hashlib
import time

import httpx

from response_intent.models import ResponseRecord


async def _fetch_one(client: httpx.AsyncClient, url: str, retries: int) -> ResponseRecord:
    start = time.perf_counter()
    attempt = 0
    while attempt <= retries:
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
                body_hash=hashlib.sha256(response.content).hexdigest(),
                size=len(response.content),
                elapsed_ms=round(elapsed_ms, 2),
            )
        except Exception as exc:  # noqa: BLE001
            attempt += 1
            if attempt > retries:
                elapsed_ms = (time.perf_counter() - start) * 1000
                return ResponseRecord(
                    url=url,
                    error=str(exc),
                    elapsed_ms=round(elapsed_ms, 2),
                )
            await asyncio.sleep(min(0.2 * attempt, 1.0))
    return ResponseRecord(url=url, error="Unknown scanning failure")


async def scan_urls(
    urls: list[str],
    timeout: float,
    concurrency: int = 20,
    retries: int = 1,
    verify_tls: bool = True,
    headers: dict[str, str] | None = None,
) -> list[ResponseRecord]:
    limits = httpx.Limits(max_connections=max(concurrency, 1), max_keepalive_connections=max(concurrency // 2, 1))
    semaphore = asyncio.Semaphore(max(concurrency, 1))

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        limits=limits,
        verify=verify_tls,
        headers=headers or {},
    ) as client:

        async def _scan(url: str) -> ResponseRecord:
            async with semaphore:
                return await _fetch_one(client, url, retries=retries)

        tasks = [_scan(url) for url in urls]
        return await asyncio.gather(*tasks)
