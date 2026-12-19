#!/usr/bin/env bash
# The acceptance runner must detect both newly passing and newly failing steps.
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vk-results.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
printf 'install #362\nsocket #569\n' > "$tmp/pending"

check() {
  local expected=$1 results=$2 mode=$3
  printf '%s\n' "$results" > "$tmp/results"
  local status=0
  bash "$root/results.sh" "$mode" "$tmp/pending" "$tmp/results" > "$tmp/output" 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    cat "$tmp/output"
    exit 1
  fi
}

check 0 $'install fail\nsocket fail\nstore pass' --expect-red
check 1 $'install pass\nsocket fail\nstore pass' --expect-red
check 1 $'install fail\nsocket fail\nstore fail' --expect-red
check 1 $'install fail\nsocket fail\nstore pass' --normal
check 1 $'install fail\nstore pass' --expect-red
printf '' > "$tmp/pending"
check 0 'store pass' --normal
check 1 'store fail' --expect-red
printf 'result accounting tests passed\n'
