#!/usr/bin/env bash
# Install the published CLI as an anonymous user would. The asset is public, so
# this uses no credentials and no tool that could look for stored ones.
# Fails without leaving a binary behind when no asset is published.
set -euo pipefail
dest=$1
case $(uname -s) in Darwin) os=darwin ;; Linux) os=linux ;; *) exit 1 ;; esac
case $(uname -m) in arm64|aarch64) arch=arm64 ;; x86_64) arch=x64 ;; *) exit 1 ;; esac
# The published asset naming is not yet settled; #362 owns this probe.
asset="$dest/vaultkeeper-$os-$arch"
trap 'rm -f "$asset"' EXIT
# `-q` must come first: it skips any curlrc, which could add credentials.
env -u GH_TOKEN -u GITHUB_TOKEN curl -q --fail --silent --show-error --location \
  --proto '=https' --connect-timeout 15 --max-time 300 --output "$asset" \
  "https://github.com/mike-north/vaultkeeper/releases/latest/download/${asset##*/}"
chmod 700 "$asset"
"$asset" --version
cp "$asset" "$dest/vaultkeeper"
