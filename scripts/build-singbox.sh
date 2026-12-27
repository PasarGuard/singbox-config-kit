#!/usr/bin/env bash
# Builds the sing-box CLI of a release from its unchanged source, with the build tags of singbox-parity.config.ts.
# Usage: scripts/build-singbox.sh <version> <output file>
set -euo pipefail
version="$1"
output="$(realpath -m "$2")"
root="$(cd "$(dirname "$0")/.." && pwd)"
tags="$(grep -oE '"with_[a-z_]+"' "$root/singbox-parity.config.ts" | tr -d '"' | paste -sd, -)"
work="$(mktemp -d)"
trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
source="$(cd "$work" && go mod download -json "github.com/sagernet/sing-box@${version}" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')"
cp -r "$source" "$work/src"
chmod -R u+w "$work/src"
cd "$work/src"
CGO_ENABLED=0 go build -trimpath -tags "$tags" -ldflags "-X github.com/sagernet/sing-box/constant.Version=${version#v} -checklinkname=0" -o "$output" ./cmd/sing-box
