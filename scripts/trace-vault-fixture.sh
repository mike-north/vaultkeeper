#!/usr/bin/env bash
# Record the inode and every name on its mount for the committed Rust fixture.
set -eu
fixture=packages/vaultkeeper/test/fixtures/rust-written-keystate/keys.enc
echo "fixture checkpoint: $1"
stat -c 'device=%d inode=%i links=%h ctime=%z %n' "$fixture"
if [[ $(stat -c '%h' "$fixture") -gt 1 ]]; then
  mount=$(stat -c '%m' "$fixture")
  sudo find "$mount" -xdev -samefile "$fixture" -print 2>/dev/null || true
fi
