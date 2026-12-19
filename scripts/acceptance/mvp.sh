#!/usr/bin/env bash
# Exercise the MVP with a disposable unlocked file store, never a real keychain.
set -euo pipefail
umask 077
mode=--normal
if [ "${1:-}" = --expect-red ] && [ "$#" -eq 1 ]; then mode=--expect-red
elif [ "$#" -ne 0 ]; then printf 'Usage: %s [--expect-red]\n' "$0" >&2; exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/vk-mvp.XXXXXX")
trap 'rm -rf "$work"' EXIT
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export HOME="$work/home" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" XDG_RUNTIME_DIR="$work/runtime"
export VAULTKEEPER_CONFIG_DIR="$work/vault" VAULTKEEPER_PASSPHRASE='acceptance-only-passphrase'
export MVP_DIR="$work"
unset VAULTKEEPER_DEV_PLAIN_KEY GH_CONFIG_DIR
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" "$VAULTKEEPER_CONFIG_DIR" "$work/bin"
results="$work/results"
: > "$results"
value='vk-mvp-synthetic-secret-83f6'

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
install_release() {
  local os arch asset
  case $(uname -s) in Darwin) os=darwin ;; Linux) os=linux ;; *) return 1 ;; esac
  case $(uname -m) in arm64|aarch64) arch=arm64 ;; x86_64) arch=x64 ;; *) return 1 ;; esac
  # The published asset naming is not yet settled; #362 owns this probe.
  gh release download --repo mike-north/vaultkeeper --pattern "vaultkeeper-$os-$arch" --dir "$work/bin" || return 1
  asset="$work/bin/vaultkeeper-$os-$arch"
  [ -f "$asset" ] || return 1
  chmod 700 "$asset" || return 1
  "$asset" --version || return 1
  cp "$asset" "$work/bin/vaultkeeper"
}

step prebuilt-install install_release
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
# Verify delivery in the child without printing its environment.
profile_run() {
  mkdir -p "$VAULTKEEPER_CONFIG_DIR/profiles" || return 1
  printf '%s\n' '{"version":1,"name":"mvp","entries":{"MVP_SECRET":{"secret":"mvp-secret","materialize":"secret"}}}' > "$VAULTKEEPER_CONFIG_DIR/profiles/mvp.json"
  "$MVP_BIN" run --profile mvp -- /bin/sh -c '[ "$MVP_SECRET" = vk-mvp-synthetic-secret-83f6 ]'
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
# Inspect a real audit record in a separate process without the unlock value.
audit_output() {
  [ -s "$VAULTKEEPER_CONFIG_DIR/keeper-audit.jsonl" ] || return 1
  if env -u VAULTKEEPER_PASSPHRASE grep -F -q "$value" "$VAULTKEEPER_CONFIG_DIR/keeper-audit.jsonl"; then return 1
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
step audit-output audit_output
step api-denial node "$root/scripts/acceptance/api-denial.mjs"
step socket-policy env -u VAULTKEEPER_PASSPHRASE node "$root/scripts/acceptance/socket.mjs"

bash "$root/scripts/acceptance/results.sh" "$mode" "$root/scripts/acceptance/expected-pending.txt" "$results"
