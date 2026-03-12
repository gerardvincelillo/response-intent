from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.table import Table

from response_intent.models import ScanReport


console = Console()


def print_console_report(report: ScanReport) -> None:
    console.print("[bold cyan]ResponseIntent Report[/bold cyan]")
    console.print(f"URLs analyzed: {report.urls_analyzed}")
    console.print(f"Responses collected: {report.responses_collected}")
    console.print(f"Unique hosts: {report.unique_hosts}")
    console.print(f"Anomalies: {report.anomalies_count}")

    severity = report.severity_counts
    console.print(
        f"Severity -> high: {severity.get('high', 0)}, "
        f"medium: {severity.get('medium', 0)}, "
        f"low: {severity.get('low', 0)}"
    )

    if not report.findings:
        console.print("[green]No anomalies identified by current heuristics.[/green]")
        return

    table = Table(title="Findings")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Confidence")
    table.add_column("Title")
    table.add_column("URLs")

    for finding in report.findings:
        table.add_row(
            finding.severity,
            finding.category,
            f"{finding.confidence:.2f}",
            finding.title,
            "\n".join(finding.urls[:3]),
        )

    console.print(table)

    responses_table = Table(title="Response Overview")
    responses_table.add_column("URL")
    responses_table.add_column("Status")
    responses_table.add_column("Size")
    responses_table.add_column("Time(ms)")
    responses_table.add_column("Error")

    for summary in report.responses[:20]:
        responses_table.add_row(
            summary.url,
            str(summary.status_code) if summary.status_code is not None else "-",
            str(summary.size),
            f"{summary.elapsed_ms:.2f}" if summary.elapsed_ms is not None else "-",
            summary.error or "",
        )
    console.print(responses_table)


def write_json_report(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = report.model_dump(mode="json")
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def write_markdown_report(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# ResponseIntent Report",
        "",
        f"- URLs analyzed: {report.urls_analyzed}",
        f"- Responses collected: {report.responses_collected}",
        f"- Unique hosts: {report.unique_hosts}",
        f"- Anomalies: {report.anomalies_count}",
        (
            "- Severity counts: "
            f"high={report.severity_counts.get('high', 0)}, "
            f"medium={report.severity_counts.get('medium', 0)}, "
            f"low={report.severity_counts.get('low', 0)}"
        ),
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("No anomalies identified by current heuristics.")
    else:
        for index, finding in enumerate(report.findings, start=1):
            lines.extend(
                [
                    f"### {index}. {finding.title}",
                    f"- Category: `{finding.category}`",
                    f"- Severity: `{finding.severity}`",
                    f"- Confidence: `{finding.confidence:.2f}`",
                    f"- Description: {finding.description}",
                    "- URLs:",
                ]
            )
            for url in finding.urls:
                lines.append(f"  - {url}")
            lines.append(f"- Evidence: `{finding.evidence}`")
            lines.append("")

    lines.extend(["## Response Overview", ""])
    lines.append("| URL | Status | Size | Time (ms) | Error |")
    lines.append("| --- | --- | --- | --- | --- |")
    for summary in report.responses:
        status = str(summary.status_code) if summary.status_code is not None else "-"
        elapsed = f"{summary.elapsed_ms:.2f}" if summary.elapsed_ms is not None else "-"
        lines.append(f"| {summary.url} | {status} | {summary.size} | {elapsed} | {summary.error or ''} |")

    path.write_text("\n".join(lines), encoding="utf-8")
