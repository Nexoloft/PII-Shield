# PII-Shield

PII-Shield is a lightweight Python tool for scanning logs/text and redacting sensitive data while preserving readability.

## Features

- Regex-based detection for:
  - Credit card numbers with Luhn validation
  - US SSNs and Texas driver's license tokens (`TXDL########`)
  - AWS access keys, GitHub tokens, and Bearer tokens
- Contextual redaction using tags such as `<CREDIT_CARD_NUMBER>`
- Entropy-based detection for high-entropy secrets that do not match explicit regex patterns
- Config-driven behavior with JSON config files
- Recursive directory scanning with include/exclude glob filters
- CI-friendly `--fail-on-detection` exit behavior

## Installation

```bash
pip install -e .
```

## CLI Usage

Use direct text:

```bash
pii-shield --text "Card 4242 4242 4242 4242 and token Bearer abc123xyz"
```

Use a file:

```bash
pii-shield --file logs.txt
```

Pipe input:

```bash
type logs.txt | pii-shield
```

Structured JSON output:

```bash
pii-shield --file logs.txt --json
```

Tune entropy sensitivity:

```bash
pii-shield --file logs.txt --entropy-threshold 4.2
```

Scan a directory recursively:

```bash
pii-shield --scan-dir . --include "*.log" --include "*.txt" --exclude ".git/*"
```

Fail builds when detections are present:

```bash
pii-shield --scan-dir . --fail-on-detection
```

Use a config file:

```bash
pii-shield --config pii-shield.config.json --scan-dir .
```

## Config File

Create a JSON file (example: `pii-shield.config.json`):

```json
{
  "entropy_threshold": 4.0,
  "include_globs": ["*.log", "*.txt", "*.json", "*.ndjson"],
  "exclude_globs": [".git/*", ".venv/*", "__pycache__/*"],
  "max_file_size_bytes": 2000000
}
```

## Running Tests

```bash
python -m unittest discover -s tests
```
