#!/usr/bin/env bash
# Run with bash packages/change-set/scripts/generate-vectors.sh.
# Regenerates spec-004.json using fixed ML-DSA-87 seeds and deterministic signatures.
set -euo pipefail
cd "$(dirname "$0")/../../.."
vectors=$(cargo run --quiet -p vaultkeeper-change-set --example generate_vectors "$@")
printf '%s\n' "$vectors" > packages/change-set/test/spec-004.json
