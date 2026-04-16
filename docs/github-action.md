# GitHub Action

## Quick Start

```yaml
# .github/workflows/security.yml
name: Security Scan
on: [push, pull_request]

jobs:
  gitspy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Qeyron/gitspy-action@v1
        with:
          fail_on: high
```

## Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `repository` | current repo | Repository to scan |
| `modules` | all | Comma-separated module list |
| `ai_provider` | none | AI provider (none/openai/anthropic/ollama) |
| `fail_on` | critical | Minimum severity to fail |
| `sarif_output` | gitspy-results.sarif | SARIF output path |

## SARIF Upload

Results are automatically uploaded to GitHub Advanced Security tab.

## AI in CI

```yaml
- uses: Qeyron/gitspy-action@v1
  with:
    ai_provider: openai
  env:
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```
