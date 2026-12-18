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
PKGS='(vaultkeeper|cli|vaultkeeper-wasm|test-helpers|cli-test-helpers)'
PUBLISHED_RE="^(packages/${PKGS}/(src/|package\\.json\$)|packages/vaultkeeper-wasm/(wasm|host)/|Cargo\\.(toml|lock)\$|crates/(vaultkeeper-core|vaultkeeper-custody|vaultkeeper-keeper|vaultkeeper-cli|vaultkeeper-wasm)/(src/|Cargo\\.toml\$))"
# Rust changes ship under @vaultkeeper/wasm's version (scripts/version.sh), so
# they need a changeset that bumps that package.
RUST_RE='^(Cargo\.(toml|lock)$|crates/(vaultkeeper-core|vaultkeeper-custody|vaultkeeper-keeper|vaultkeeper-cli|vaultkeeper-wasm)/)'

MERGE_BASE="$(git merge-base "$BASE" "$HEAD")"
CHANGED="$(git -c core.quotePath=false diff --no-renames --name-only "$MERGE_BASE" "$HEAD")"

published="$(printf '%s\n' "$CHANGED" | grep -E "$PUBLISHED_RE" || true)"
if [ -z "$published" ]; then
  echo "No published code changed; no changeset needed."
  exit 0
fi

if [ "${SKIP_LABEL:-false}" = "true" ]; then
  echo "Published code changed; the changeset requirement is waived by the no-changeset label."
  exit 0
fi

# Changesets this PR adds or edits (a follow-up may amend a pending one).
changesets="$(git -c core.quotePath=false diff --no-renames --name-only --diff-filter=AM "$MERGE_BASE" "$HEAD" -- '.changeset/*.md' | grep -v '^\.changeset/README\.md$' || true)"

fail() {
  echo "::error::$1"
  echo "Changed published files:"
  printf '%s\n' "$published" | sed 's/^/  /'
  echo
  echo "Run 'pnpm exec changeset' and commit the file it creates, or add the"
  echo "'no-changeset' label if this change should not be released."
  exit 1
}

[ -n "$changesets" ] || fail "This PR changes published code but adds no changeset."

if printf '%s\n' "$published" | grep -qE "$RUST_RE"; then
  names_wasm=false
  while IFS= read -r f; do
    if git show "$HEAD:$f" | tr -d '\r' | awk 'NR==1 && /^---$/ {f=1; next} f && /^---$/ {exit} f' | grep -qE "^['\"]?@vaultkeeper/wasm['\"]?:"; then
      names_wasm=true
    fi
  done <<< "$changesets"
  [ "$names_wasm" = true ] || fail "This PR changes Rust crates, which take @vaultkeeper/wasm's version, but no changeset bumps @vaultkeeper/wasm."
fi

echo "Changeset found:"
printf '%s\n' "$changesets" | sed 's/^/  /'
