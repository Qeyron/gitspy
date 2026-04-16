# AI Setup

AI classification is optional. GitSpy works fully offline without it.

## OpenAI

```bash
export OPENAI_API_KEY=sk-...
gitspy scan <url> --ai openai
gitspy scan <url> --ai openai --model gpt-4o
```

## Anthropic

```bash
export ANTHROPIC_API_KEY=sk-ant-...
gitspy scan <url> --ai anthropic
gitspy scan <url> --ai anthropic --model claude-sonnet-4-20250514
```

## Ollama (local)

```bash
ollama pull llama3
gitspy scan <url> --ai ollama
gitspy scan <url> --ai ollama --model llama3
```

## Config file

```yaml
ai:
  provider: "openai"
  model: "gpt-4o-mini"
  api_key_env: "OPENAI_API_KEY"
```

## Security

Secrets found in scans are automatically redacted before being sent to any LLM API.
`AKIA...` becomes `[REDACTED]`.
