from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer

from response_intent.analyzer import analyze_responses
from response_intent.models import AnalysisConfig, ScanOptions
from response_intent.reporting import print_console_report, write_json_report, write_markdown_report
from response_intent.scanner import scan_urls
from response_intent.utils import load_urls_from_file, parse_header_options

app = typer.Typer(help="ResponseIntent: inspect HTTP response behavior anomalies.")


@app.callback()
def main() -> None:
    """ResponseIntent CLI entrypoint."""


@app.command("scan")
def scan_command(
    url_file: Annotated[Path, typer.Argument(exists=True, readable=True, help="Text file containing one URL per line")],
    json_output: Annotated[Path | None, typer.Option("--json", help="Write JSON report")] = None,
    md_output: Annotated[Path | None, typer.Option("--md", help="Write Markdown report")] = None,
    timeout: Annotated[float, typer.Option("--timeout", min=1.0, help="HTTP timeout in seconds")] = 10.0,
    threshold: Annotated[
        float,
        typer.Option(
            "--threshold",
            min=0.0,
            max=1.0,
            help="Similarity threshold below which responses are flagged",
        ),
    ] = 0.75,
    concurrency: Annotated[int, typer.Option("--concurrency", min=1, help="Max concurrent HTTP requests")] = 20,
    retries: Annotated[int, typer.Option("--retries", min=0, max=5, help="Retry count per URL on failure")] = 1,
    verify_tls: Annotated[bool, typer.Option("--verify-tls/--no-verify-tls", help="Enable TLS certificate verification")] = True,
    header: Annotated[list[str], typer.Option("--header", help="Custom request header. Format: 'Name: Value'")] = [],
    max_pairs: Annotated[
        int,
        typer.Option("--max-pairs", min=100, help="Maximum pairwise comparisons for size/similarity analysis"),
    ] = 5000,
) -> None:
    urls = load_urls_from_file(url_file)
    if not urls:
        raise typer.BadParameter("No URLs found in the input file.")

    try:
        headers = parse_header_options(header)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    options = ScanOptions(
        timeout=timeout,
        threshold=threshold,
        concurrency=concurrency,
        retries=retries,
        verify_tls=verify_tls,
        headers=headers,
        max_pairs=max_pairs,
    )
    records = asyncio.run(
        scan_urls(
            urls,
            timeout=options.timeout,
            concurrency=options.concurrency,
            retries=options.retries,
            verify_tls=options.verify_tls,
            headers=options.headers,
        )
    )

    config = AnalysisConfig(similarity_threshold=options.threshold, max_pairwise_comparisons=options.max_pairs)
    report = analyze_responses(records, config=config)
    print_console_report(report)

    if json_output:
        write_json_report(report, json_output)
    if md_output:
        write_markdown_report(report, md_output)


if __name__ == "__main__":
    app()
