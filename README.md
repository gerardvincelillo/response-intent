# ResponseIntent

ResponseIntent is a focused security automation CLI tool that analyzes HTTP responses across multiple URLs and highlights suspicious response behavior patterns for manual investigation.

## Purpose

ResponseIntent is built for:

- security engineers
- bug bounty researchers
- pentesters
- developers reviewing application behavior

It does **not** claim to automatically detect vulnerabilities.

## Features

- Scans URL targets from a text file
- Collects response metadata:
  - status code
  - headers
  - response body
  - response size
  - response time
- Detects suspicious behavior patterns:
  - response size anomalies
  - low body similarity
  - inconsistent status codes
  - header inconsistencies
  - possible enumeration behavior
- Rich console summary with severity breakdown
- Optional JSON and Markdown report export

## Install

```bash
pip install .
```

For development:

```bash
pip install -e .[dev]
```

## Usage

```bash
responseintent scan urls.txt
```

Optional flags:

```bash
responseintent scan urls.txt --json report.json --md report.md --timeout 15 --threshold 0.70
```

### Input file format

`urls.txt` should contain one URL per line. Empty lines and `#` comments are ignored.

```txt
https://example.com/api/user?id=1
https://example.com/api/user?id=2
https://example.com/admin/dashboard
```

## Heuristic scoring notes

Suspicion increases when:

- URL contains parameters like `id`, `user_id`, `account_id`
- large response size differences are observed
- body similarity between responses is low
- status codes vary across related endpoints
- path contains sensitive keywords (for example `admin`, `internal`, `debug`)

These are investigation signals, not vulnerability claims.

## Project layout

```text
response-intent/
  response_intent/
    __init__.py
    cli.py
    scanner.py
    analyzer.py
    comparators.py
    heuristics.py
    models.py
    reporting.py
    utils.py
  tests/
  README.md
  pyproject.toml
  .gitignore
  LICENSE
```

## Run tests

```bash
pytest
```