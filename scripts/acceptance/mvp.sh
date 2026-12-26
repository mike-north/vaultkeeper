#!/usr/bin/env bash
# Exercise the MVP with a disposable unlocked file store, never a real keychain.
set -euo pipefail
umask 077
mode=--normal
if [ "${1:-}" = --expect-red ] && [ "$#" -eq 1 ]; then mode=--expect-red
elif [ "$#" -ne 0 ]; then printf 'Usage: %s [--expect-red]\n' "$0" >&2; exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
# On macOS, run everything where /usr/bin/security cannot be launched.
if [ "$(uname -s)" = Darwin ] && [ "${VK_MVP_SANDBOXED:-}" != 1 ]; then
  export VK_MVP_SANDBOXED=1
  exec /usr/bin/sandbox-exec -f "$root/scripts/acceptance/no-keychain.sb" "$BASH" "$0" "$@"
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/vk-mvp.XXXXXX")
trap 'rm -rf "$work"' EXIT
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export HOME="$work/home" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" XDG_RUNTIME_DIR="$work/runtime"
export VAULTKEEPER_CONFIG_DIR="$work/vault" VAULTKEEPER_PASSPHRASE='acceptance-only-passphrase'
export MVP_DIR="$work"
unset VAULTKEEPER_DEV_PLAIN_KEY GH_CONFIG_DIR GH_TOKEN GITHUB_TOKEN
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" "$VAULTKEEPER_CONFIG_DIR" "$work/bin"
results="$work/results"
: > "$results"
value='vk-mvp-synthetic-secret-83f6'

# Trust the sandbox only after seeing it refuse the harmless stand-in.
if [ "$(uname -s)" = Darwin ]; then
  printf '#!/bin/sh\nexit 0\n' > "$work/vk-mvp-exec-probe"
  chmod 700 "$work/vk-mvp-exec-probe"
  if "$work/vk-mvp-exec-probe" 2>/dev/null; then
    printf 'FAIL keychain-sandbox\n' >&2
    exit 1
  fi
fi

# No step may use a tool that reads stored credentials: `gh` without a token
# falls back to the system keychain. Shadow these tools and record any call.
mkdir "$work/guard"
for tool in gh security; do
  printf '#!/bin/sh\nprintf "%%s\\n" %s >> "%s"\nexit 1\n' "$tool" "$work/credential-calls" > "$work/guard/$tool"
  chmod 700 "$work/guard/$tool"
done
export PATH="$work/guard:$PATH"
credential_tools() { [ ! -e "$work/credential-calls" ]; }

# Each probe reports an outcome even when earlier work failed, so regressions
# outside the reviewed pending set cannot be silently masked.
step() {
  local id=$1
  shift
  if ( "$@" ) > "$work/$id.log" 2>&1; then printf '%s pass\n' "$id" >> "$results"
  else printf '%s fail\n' "$id" >> "$results"
  fi
}

# Test the release distribution independently of the source-build fallback.
step prebuilt-install bash "$root/scripts/acceptance/install-release.sh" "$work/bin"
if [ ! -x "$work/bin/vaultkeeper" ]; then
  # Until release artifacts exist, build into the disposable directory.
  if ! cargo build --quiet --manifest-path "$root/Cargo.toml" -p vaultkeeper-cli --target-dir "$work/target"; then
    printf 'FAIL fallback-build\n' >&2
    exit 1
  fi
  cp "$work/target/debug/vaultkeeper" "$work/bin/vaultkeeper"
fi
export MVP_BIN="$work/bin/vaultkeeper"

# Create the vault and write the synthetic value through stdin.
store() {
  "$MVP_BIN" config init || return 1
  printf '%s' "$value" | "$MVP_BIN" store --name mvp-secret
}
# Copy the native audit log so the records one use adds can be told apart.
copy_audit() {
  if [ -e "$VAULTKEEPER_CONFIG_DIR/keeper-audit.jsonl" ]; then cp "$VAULTKEEPER_CONFIG_DIR/keeper-audit.jsonl" "$1"
  else : > "$1"
  fi
}
# Verify delivery in the child without printing its environment.
profile_run() {
  mkdir -p "$VAULTKEEPER_CONFIG_DIR/profiles" || return 1
  printf '%s\n' '{"version":1,"name":"mvp","entries":{"MVP_SECRET":{"secret":"mvp-secret","materialize":"secret"}}}' > "$VAULTKEEPER_CONFIG_DIR/profiles/mvp.json"
  copy_audit "$work/profile-run.audit-before" || return 1
  "$MVP_BIN" run --profile mvp -- /bin/sh -c '[ "$MVP_SECRET" = vk-mvp-synthetic-secret-83f6 ]' || return 1
  copy_audit "$work/profile-run.audit-after"
}
# Demand a running service or the job-scoped daemon allowed in CI.
daemon_start() {
  # #571 will define the status schema; a successful "stopped" response is
  # not evidence that the CLI started a service or a job-scoped daemon.
  "$MVP_BIN" daemon status --json > "$work/daemon-status.json" || return 1
  node -e 'const s = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); if (s.running !== true || (s.installed !== true && s.mode !== "job")) process.exit(1)' "$work/daemon-status.json"
}
# Read the same outputs a separate caller can see without displaying values.
cli_output() {
  "$MVP_BIN" profile show mvp > "$work/cli-visible" 2>&1 || return 1
  "$MVP_BIN" run --profile mvp --dry-run >> "$work/cli-visible" 2>&1 || return 1
  if grep -F -q "$value" "$work/cli-visible" "$work/store.log" "$work/profile-run.log"; then return 1
  else [ "$?" -eq 1 ]
  fi
}
step store store
step profile-run profile_run
step embedded-fetch node "$root/scripts/acceptance/fetch.mjs"
step daemon-start daemon_start
# Keep daemon-backed delivery distinct from the embedded SDK baseline.
daemon_fetch() {
  daemon_start || return 1
  node "$root/scripts/acceptance/daemon-fetch.mjs"
}
step daemon-fetch daemon_fetch
step cli-output cli_output
# Inspect both audit logs in a separate process without the unlock value.
step audit-output env -u VAULTKEEPER_PASSPHRASE node "$root/scripts/acceptance/audit.mjs"
step api-denial node "$root/scripts/acceptance/api-denial.mjs"
step socket-policy env -u VAULTKEEPER_PASSPHRASE node "$root/scripts/acceptance/socket.mjs"
step credential-tools credential_tools

bash "$root/scripts/acceptance/results.sh" "$mode" "$root/scripts/acceptance/expected-pending.txt" "$results"
