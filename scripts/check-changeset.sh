#!/usr/bin/env bash
# Usage: scripts/check-changeset.sh <base-sha> <head-sha>
#
# Exits non-zero when the range changes code that ships in a published npm
# package or crate but adds no .changeset/*.md file. Set SKIP_LABEL=true (the
# CI job does this for the `no-changeset` label) to allow it anyway.

set -euo pipefail

BASE="${1:?base sha required}"
HEAD="${2:?head sha required}"

# Paths whose changes reach users through a release. Tests, docs, private
# packages (cli-tests) and dev-only crates (conformance, stub-tools) are left out.
PUBLISHED_RE='^(packages/(vaultkeeper|cli|vaultkeeper-wasm|test-helpers|cli-test-helpers)/(src|wasm)/|packages/(vaultkeeper|cli|vaultkeeper-wasm|test-helpers|cli-test-helpers)/package\.json$|crates/(vaultkeeper-core|vaultkeeper-cli|vaultkeeper-wasm)/(src/|Cargo\.toml$))'

MERGE_BASE="$(git merge-base "$BASE" "$HEAD")"

published="$(git diff --name-only "$MERGE_BASE" "$HEAD" | grep -E "$PUBLISHED_RE" || true)"
if [ -z "$published" ]; then
  echo "No published code changed; no changeset needed."
  exit 0
fi

added="$(git diff --name-only --diff-filter=A "$MERGE_BASE" "$HEAD" -- '.changeset/*.md' | grep -v '^\.changeset/README\.md$' || true)"
if [ -n "$added" ]; then
  echo "Changeset found:"
  printf '  %s\n' $added
  exit 0
fi

if [ "${SKIP_LABEL:-false}" = "true" ]; then
  echo "Published code changed without a changeset, allowed by the no-changeset label."
  exit 0
fi

echo "::error::This PR changes published code but adds no changeset."
echo "Changed published files:"
printf '  %s\n' $published
echo
echo "Run 'pnpm exec changeset' and commit the file it creates, or add the"
echo "'no-changeset' label if this change should not be released."
exit 1
