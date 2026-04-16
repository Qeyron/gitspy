# Architecture

GitSpy is a supply-chain security auditor for GitHub repositories.

## Pipeline

```
CLI (Typer) → Orchestrator → [Secrets, SCA, Patterns, RepoHealth] → AI Classifier → Reporter
```

## Modules

| Module | Purpose | Key tech |
|--------|---------|----------|
| Secrets Scanner | API keys, tokens, passwords in git history | regex + entropy + context |
| SCA Scanner | Vulnerable dependencies | OSV.dev + NVD API |
| Code Patterns | Backdoors, obfuscation, typosquatting | tree-sitter AST + regex |
| Repo Health | Trust signals, maintainer analysis | gitpython |

## Scoring

Trust Score = 100 - sum(penalties). Graded A+ through F.

## AI Classifier

Optional. Classifies finding severity via OpenAI / Anthropic / Ollama.
Secrets are redacted before sending to any external API.
