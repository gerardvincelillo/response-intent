# ResponseIntent

ResponseIntent is a security automation CLI for analyzing HTTP responses across many URLs and surfacing suspicious behavior patterns for manual triage.

It is designed for security engineers, bug bounty researchers, pentesters, and developers reviewing application behavior.

## Important Scope

ResponseIntent does **not** claim to automatically find vulnerabilities.

It highlights response anomalies that may indicate issues such as:

- broken access control patterns
- object enumeration behavior
- inconsistent backend routing
- unexpected content variance

Use findings as investigation leads, not final security conclusions.

## Key Capabilities

- Batch-scan URL lists from file input
- Concurrent asynchronous HTTP scanning with retry support
- Optional custom headers for authenticated or context-aware scans
- Configurable TLS verification controls
- Collect response metadata:
  - status code
  - headers
  - response body
  - body hash
  - response size
  - response time
- Detect anomaly categories:
  - response size anomalies
  - response body similarity anomalies
  - status code inconsistencies
  - header inconsistencies
  - possible enumeration patterns
  - query-parameter variance on same endpoint path
  - response-time outliers
- Export reports to:
  - console (Rich tables)
  - JSON
  - Markdown

## Installation

### Requirements

- Python 3.11+

### Install (local)

```bash
pip install .
```

### Install (development)

```bash
pip install -e .[dev]
```

## Quick Start

Create a URL list:

```txt
https://target.tld/api/user?id=1
https://target.tld/api/user?id=2
https://target.tld/api/user?id=3
https://target.tld/admin/profile
```

Run a scan:

```bash
responseintent scan urls.txt
```

Export reports:

```bash
responseintent scan urls.txt --json out/report.json --md out/report.md
```

## CLI Reference

### Command

```bash
responseintent scan <urls.txt>
```

### Options

- `--json <path>`: Write JSON report
- `--md <path>`: Write Markdown report
- `--timeout <seconds>`: Per-request timeout (default: `10`)
- `--threshold <float>`: Similarity threshold in `[0.0, 1.0]` (default: `0.75`)
- `--concurrency <int>`: Max in-flight requests (default: `20`)
- `--retries <int>`: Retries per URL on request failure (default: `1`)
- `--verify-tls / --no-verify-tls`: TLS cert verification toggle (default: verify enabled)
- `--header "Name: Value"`: Add request header (repeatable)
- `--max-pairs <int>`: Cap pairwise comparisons for size/similarity analysis (default: `5000`)

### Example: Authenticated scan with tuning

```bash
responseintent scan urls.txt \
  --header "Authorization: Bearer <token>" \
  --header "User-Agent: ResponseIntent/0.1" \
  --concurrency 40 \
  --retries 2 \
  --timeout 20 \
  --threshold 0.70 \
  --max-pairs 10000 \
  --json reports/scan.json \
  --md reports/scan.md
```

## Input File Format

- One URL per line
- Empty lines ignored
- Lines starting with `#` ignored
- Duplicate URLs are automatically removed while preserving order

Example:

```txt
# User endpoints
https://example.com/api/user?id=1
https://example.com/api/user?id=2

# Admin endpoint
https://example.com/admin
```

## Detection Logic

ResponseIntent uses heuristic anomaly detection.

### Suspicion increases when

- URL contains parameters like `id`, `user_id`, `account_id`, `uid`, `gid`
- endpoint path includes sensitive keywords like `admin`, `internal`, `token`, `debug`
- status codes vary across related endpoint families
- response bodies for similar endpoint groups diverge heavily
- response sizes differ beyond configured ratio thresholds

### Implemented anomaly categories

- `status_inconsistency`
- `header_inconsistency`
- `size_anomaly`
- `similarity_anomaly`
- `enumeration_pattern`
- `parameter_variance`
- `timing_outlier`
- `request_error`

Each finding includes:

- category
- severity (`low`, `medium`, `high`)
- confidence (`0.0` to `1.0`)
- descriptive evidence block

## Output Details

### Console output

- overall scan metrics
- severity counts
- findings table
- per-URL response overview table

### JSON output

JSON includes:

- global metrics (`urls_analyzed`, `responses_collected`, `unique_hosts`, `anomalies_count`)
- `severity_counts`
- `findings`
- `responses` summary list

### Markdown output

Markdown includes:

- scan summary
- per-finding detail blocks
- response overview table

## Performance Notes

- Pairwise response comparisons are capped with `--max-pairs`
- Body hashes short-circuit expensive similarity comparisons for identical responses
- Asynchronous scanning + configurable concurrency improve throughput for large lists

For very large scans, start with:

- lower `--concurrency` if target rate-limits aggressively
- lower `--max-pairs` for faster initial triage
- higher `--timeout` on high-latency targets

## Responsible Use

Run only against targets you own or are explicitly authorized to test.

ResponseIntent can generate behavior signals that require manual validation. Avoid making security claims from heuristics alone.

## Development

### Run tests

```bash
python -m pytest -q
```

## Project Structure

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

## License

MIT