# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting Vulnerabilities

Do not open a public GitHub issue for security vulnerabilities.

Use [GitHub's private vulnerability reporting](https://github.com/Qeyron/gitspy/security/advisories/new) to submit a report. Provide reproduction steps and allow reasonable time for a fix before public disclosure.

## Security Considerations

GitSpy is a security scanner that analyzes third-party code. Key security areas:

- **Secret Redaction** - all secrets found during scans are masked before sending to external AI APIs. Raw secret values never leave the local machine when using AI classification.
- **Temporary Clones** - remote repositories are cloned to system temp directories and cleaned up after scan completion.
- **No Data Collection** - GitSpy does not phone home, collect telemetry, or transmit scan results anywhere.
- **NVD/OSV API** - vulnerability lookups are sent as package name + version only, no source code is transmitted.
- **SQLite Cache** - vulnerability cache is stored locally at `~/.cache/gitspy/nvd_cache.db` with 24-hour TTL.

## Dogfooding

GitSpy scans itself on every push to main via the [self-scan workflow](.github/workflows/self-scan.yml).
