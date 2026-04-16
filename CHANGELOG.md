# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-04-03

### Added

**Scan Modules**
- Secrets Scanner with 40+ regex patterns, Shannon entropy filter, and context analysis (test files, placeholders, .env.example detection)
- SCA Scanner with 7 dependency parsers (requirements.txt, Pipfile.lock, pyproject.toml, package.json, package-lock.json, go.mod, Cargo.toml)
- OSV.dev and NVD API v2 vulnerability lookup with SQLite cache (24h TTL)
- Typosquatting detection via Levenshtein distance for npm and PyPI ecosystems
- Code Patterns scanner with tree-sitter AST analysis and regex fallback
- Obfuscation detection (eval+base64, fromCharCode chains, hex strings, dynamic imports)
- Backdoor detection (reverse shells, DNS exfiltration, crypto miners, system path writes)
- Repo Health analysis (maintainer takeover signals, abandoned repos, force-push, binary files, CI/CD inspection)

**AI Classification**
- Optional AI severity classification via OpenAI, Anthropic, or Ollama
- Secret redaction before LLM API calls
- Batch classification (all findings in single request)
- False positive detection

**Reports**
- Rich console output with colored severity badges and trust score bar
- Self-contained HTML report with dark cyber theme, interactive filters, and animated counters
- JSON export
- SARIF output for GitHub Advanced Security integration
- SVG badge generator

**CLI**
- Typer-based CLI with scan, badge, and version commands
- Configurable via .gitspy.yml or CLI flags
- Fail threshold for CI (--fail-on)

**Infrastructure**
- GitHub Action (composite) with SARIF upload
- CI workflow (lint + typecheck + test on Python 3.11-3.13)
- Release workflow (PyPI publish + GitHub Release on tag)
- Self-scan dogfooding workflow
- 50 unit tests across all modules
