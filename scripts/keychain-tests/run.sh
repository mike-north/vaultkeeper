#!/bin/bash
# Runs the live Keychain tests as the 'vktest' user. Manual only.
#
# The test binary is built as you, then run as 'vktest', which therefore needs
# neither a Rust toolchain nor access to this checkout. sudo asks for your
# password.
set -euo pipefail

USER_NAME=vktest
cd "$(dirname "$0")/../.."

id "$USER_NAME" >/dev/null 2>&1 || {
  echo "No '$USER_NAME' user. Run scripts/keychain-tests/create-test-user.sh first." >&2
  exit 1
}

# --no-run compiles without executing anything.
binary="$(cargo test -p vaultkeeper-custody --test keychain_conformance --no-run 2>&1 |
  sed -n 's/.*Executable .*(\(.*\))$/\1/p')"
[[ -x "$binary" ]] || { echo "Could not build the keychain test binary." >&2; exit 1; }

stage="$(mktemp -d /tmp/vk-keychain-tests.XXXXXX)"
trap 'rm -rf "$stage"' EXIT
cp "$binary" "$stage/keychain_conformance"
chmod 755 "$stage" "$stage/keychain_conformance"

# A clean environment: 'security' reads keychain preferences from $HOME, so it
# must be the test user's home and not yours.
cd "$stage"
sudo -u "$USER_NAME" /usr/bin/env -i HOME="/Users/$USER_NAME" PATH=/usr/bin:/bin \
  ./keychain_conformance --ignored --test-threads=1 --nocapture
