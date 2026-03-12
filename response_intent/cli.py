from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer

from response_intent.analyzer import analyze_responses
from response_intent.models import AnalysisConfig, ScanOptions
from response_intent.reporting import print_console_report, write_json_report, write_markdown_report
from response_intent.scanner import scan_urls
from response_intent.utils import load_urls_from_file

app = typer.Typer(help="ResponseIntent: inspect HTTP response behavior anomalies.")


@app.callback()
def main() -> None:
    """ResponseIntent CLI entrypoint."""


@app.command("scan")
def scan_command(
    url_file: Annotated[Path, typer.Argument(exists=True, readable=True, help="Text file containing one URL per line")],
    json_output: Annotated[Path | None, typer.Option("--json", help="Write JSON report")]=None,
    md_output: Annotated[Path | None, typer.Option("--md", help="Write Markdown report")]=None,
    timeout: Annotated[float, typer.Option("--timeout", min=1.0, help="HTTP timeout in seconds")]=10.0,
    threshold: Annotated[
        float,
        typer.Option(
            "--threshold",
            min=0.0,
            max=1.0,
            help="Similarity threshold below which responses are flagged",
        ),
    ] = 0.75,
) -> None:
    urls = load_urls_from_file(url_file)
    if not urls:
        raise typer.BadParameter("No URLs found in the input file.")

    options = ScanOptions(timeout=timeout, threshold=threshold)
    records = asyncio.run(scan_urls(urls, timeout=options.timeout))

    config = AnalysisConfig(similarity_threshold=options.threshold)
    report = analyze_responses(records, config=config)
    print_console_report(report)

    if json_output:
        write_json_report(report, json_output)
    if md_output:
        write_markdown_report(report, md_output)


if __name__ == "__main__":
    app()
