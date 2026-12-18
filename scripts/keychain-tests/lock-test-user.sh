#!/bin/bash
# Limits the 'vktest' account to what the Keychain tests need (sudo from your
# own account): hidden from the login window, and no SSH or Screen Sharing.
#
# Run it from your own admin account. Safe to run again: each setting is checked
# first and only changed if needed.
#
# Note: this adds you to both access groups, even if you were not in them. If
# Remote Login or Screen Sharing currently allows "all users", creating its
# access group limits it to the group's members (you).
set -euo pipefail

USER_NAME=vktest
me="${SUDO_USER:-$(id -un)}"

[[ "$(uname)" == Darwin ]] || { echo "This script is for macOS only." >&2; exit 1; }
[[ "$me" != "$USER_NAME" && "$me" != root ]] || { echo "Run this from your own account." >&2; exit 1; }
id "$USER_NAME" >/dev/null 2>&1 || { echo "No '$USER_NAME' user. Run create-test-user.sh first." >&2; exit 1; }

is_member() { dseditgroup -o checkmember -m "$1" "$2" >/dev/null 2>&1; }

if [[ "$(dscl . -read "/Users/$USER_NAME" IsHidden 2>/dev/null)" == *" 1" ]]; then
  echo "ok   $USER_NAME is hidden from the login window"
else
  sudo dscl . -create "/Users/$USER_NAME" IsHidden 1
  echo "set  $USER_NAME is hidden from the login window"
fi

# A group this run created but has not yet added you to would refuse everyone,
# so remove it if the script stops in between.
empty_group=""
trap '[[ -z "$empty_group" ]] || sudo dseditgroup -o delete "$empty_group"' EXIT

for group in com.apple.access_ssh com.apple.access_screensharing; do
  if dseditgroup -o read "$group" >/dev/null 2>&1; then
    echo "ok   $group exists"
  else
    empty_group="$group"
    sudo dseditgroup -o create "$group"
    echo "set  created $group (only its members can now use this service)"
  fi

  # Add you before anything else, so you are never locked out.
  if is_member "$me" "$group"; then
    echo "ok   $me is in $group"
  else
    sudo dseditgroup -o edit -a "$me" -t user "$group"
    echo "set  added $me to $group"
  fi
  empty_group=""

  if is_member "$USER_NAME" "$group"; then
    sudo dseditgroup -o edit -d "$USER_NAME" -t user "$group"
    # Membership can also come through a nested group, which needs a person.
    if is_member "$USER_NAME" "$group"; then
      echo "ERROR: $USER_NAME is still in $group through another group." >&2
      exit 1
    fi
    echo "set  removed $USER_NAME from $group"
  else
    echo "ok   $USER_NAME is not in $group"
  fi
done
