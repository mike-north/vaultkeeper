#!/bin/bash
# Creates the dedicated macOS account that the live Keychain tests run as.
#
# Why a separate account: those tests change the default keychain and the
# keychain search list. Both settings are per user, so under this account they
# cannot affect your own.
#
# Run it yourself, once, from an admin account:  bash create-test-user.sh
# It asks for your password (sudo), then for a new password for the account.
#
# To remove the account later:  sudo sysadminctl -deleteUser vktest
set -euo pipefail

USER_NAME=vktest # must match TEST_USER in tests/keychain_conformance.rs

[[ "$(uname)" == Darwin ]] || { echo "This script is for macOS only." >&2; exit 1; }

if id "$USER_NAME" >/dev/null 2>&1; then
  echo "User '$USER_NAME' already exists; nothing to do."
  exit 0
fi

# A standard account (no -admin flag). "-password -" prompts for the password,
# so it never appears in your shell history or the process list.
sudo sysadminctl -addUser "$USER_NAME" -fullName "Vaultkeeper Keychain Tests" -password -

# Create the home folder now instead of at first login.
sudo createhomedir -c -u "$USER_NAME"

# Keep the account out of the login window.
sudo dscl . -create "/Users/$USER_NAME" IsHidden 1

# Fail loudly if the account did not come out as intended.
id "$USER_NAME" >/dev/null
if dseditgroup -o checkmember -m "$USER_NAME" admin >/dev/null 2>&1; then
  echo "ERROR: '$USER_NAME' is an administrator; it should be a standard user." >&2
  exit 1
fi
echo "Created standard user '$USER_NAME'."
