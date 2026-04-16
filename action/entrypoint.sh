#!/usr/bin/env bash
set -euo pipefail

MODULES="${INPUT_MODULES:-secrets,sca,patterns,repo_health}"
AI_PROVIDER="${INPUT_AI_PROVIDER:-none}"
FAIL_ON="${INPUT_FAIL_ON:-critical}"
SARIF_OUTPUT="${INPUT_SARIF_OUTPUT:-gitspy-results.sarif}"

gitspy scan . \
  --modules "$MODULES" \
  --ai "$AI_PROVIDER" \
  --format sarif \
  --output "$SARIF_OUTPUT" \
  --fail-on "$FAIL_ON"
