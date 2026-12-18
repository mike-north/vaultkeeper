#!/usr/bin/env bash
# Regenerates or checks the committed custody, keeper and core public-API listings
# (docs/specs/001 §3.1). Wired as `pnpm check:rust-api` / `pnpm
# generate:rust-api` (see root package.json) — the same regeneration-diff
# pattern as `check:api-report`/`generate:api-report` for the TS packages.
#
# Usage: scripts/rust-public-api.sh <check|generate>
#
# Requires the pinned nightly toolchain and `cargo-public-api` version from
# crates/vaultkeeper-core/rust-api-toolchain.env to be installed:
#   rustup toolchain install <RUST_API_NIGHTLY_TOOLCHAIN>
#   cargo install cargo-public-api --version <CARGO_PUBLIC_API_VERSION> --locked
set -euo pipefail

mode="${1:-}"
if [[ "${mode}" != "check" && "${mode}" != "generate" ]]; then
  echo "Usage: scripts/rust-public-api.sh <check|generate>" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
toolchain_env="${repo_root}/crates/vaultkeeper-core/rust-api-toolchain.env"

# Parse KEY=VALUE pairs without evaluating the file, mirroring how the CI
# job loads it via $GITHUB_ENV (also non-evaluating).
read_env_key() {
  local key="$1"
  local value
  value="$(grep -E "^${key}=" "${toolchain_env}" | tail -n1 | cut -d= -f2-)"
  if [[ -z "${value}" ]]; then
    echo "::error::${key} is missing from ${toolchain_env}" >&2
    exit 1
  fi
  printf '%s' "${value}"
}

RUST_API_NIGHTLY_TOOLCHAIN="$(read_env_key RUST_API_NIGHTLY_TOOLCHAIN)"
CARGO_PUBLIC_API_VERSION="$(read_env_key CARGO_PUBLIC_API_VERSION)"

if ! command -v cargo >/dev/null 2>&1; then
  echo "::error::cargo not found on PATH" >&2
  exit 1
fi

if ! cargo "+${RUST_API_NIGHTLY_TOOLCHAIN}" --version >/dev/null 2>&1; then
  echo "::error::Pinned toolchain '${RUST_API_NIGHTLY_TOOLCHAIN}' is not installed. Run: rustup toolchain install ${RUST_API_NIGHTLY_TOOLCHAIN}" >&2
  exit 1
fi

if ! command -v cargo-public-api >/dev/null 2>&1; then
  echo "::error::cargo-public-api not found on PATH. Run: cargo install cargo-public-api --version ${CARGO_PUBLIC_API_VERSION} --locked" >&2
  exit 1
fi

installed_version="$(cargo public-api --version | awk '{print $2}')"
if [[ "${installed_version}" != "${CARGO_PUBLIC_API_VERSION}" ]]; then
  echo "::error::Installed cargo-public-api version (${installed_version}) does not match the pinned version (${CARGO_PUBLIC_API_VERSION}) in crates/vaultkeeper-core/rust-api-toolchain.env. Run: cargo install cargo-public-api --version ${CARGO_PUBLIC_API_VERSION} --locked --force" >&2
  exit 1
fi

fresh_file="$(mktemp)"
stderr_file="$(mktemp)"
atomic_tmp=""
cleanup() {
  rm -f "${fresh_file}" "${stderr_file}"
  if [[ -n "${atomic_tmp}" ]]; then
    rm -f "${atomic_tmp}"
  fi
}
trap cleanup EXIT

# -sss omits blanket impls, auto trait impls (Send/Sync/Unpin/...), and
# auto-derived impls — noise that changes with the compiler/dependency
# versions without being a real surface change, while still catching every
# real addition/removal/rename of a public item or trait impl.
#
# stderr is captured (not discarded) so that a failure still surfaces its
# diagnostic output below; on success it's suppressed to keep the normal
# rustdoc-build chatter out of `check`/`generate` output.
status=0
for crate in vaultkeeper-custody vaultkeeper-keeper vaultkeeper-core; do
  committed_file="${repo_root}/crates/${crate}/public-api.txt"
  if ! cargo "+${RUST_API_NIGHTLY_TOOLCHAIN}" public-api \
    --manifest-path "${repo_root}/crates/${crate}/Cargo.toml" \
    -p "${crate}" \
    -sss \
    > "${fresh_file}" 2>"${stderr_file}"; then
    echo "::error::cargo public-api failed for ${crate}:" >&2
    cat "${stderr_file}" >&2
    exit 1
  fi

  if [[ "${mode}" == "generate" ]]; then
    # Same-directory rename keeps each listing complete for concurrent readers.
    atomic_tmp="$(mktemp "${committed_file}.XXXXXX")"
    cp "${fresh_file}" "${atomic_tmp}"
    chmod 0644 "${atomic_tmp}"
    mv "${atomic_tmp}" "${committed_file}"
    atomic_tmp=""
    echo "Wrote ${committed_file}"
  elif diff -u "${committed_file}" "${fresh_file}"; then
    echo "crates/${crate}/public-api.txt is up to date."
  else
    echo "::error::crates/${crate}/public-api.txt is stale. Regenerate the Rust API listings with pnpm generate:rust-api." >&2
    status=1
  fi
done

exit "${status}"
