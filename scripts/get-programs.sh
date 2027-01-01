#!/usr/bin/env bash
# Downloads the programs that Bitwarden and 1Password make, from Bitwarden and 1Password.
# Usage: scripts/get-programs.sh x86_64|aarch64 OUT
set -euo pipefail
arch=$1 out=$2
mkdir -p "$out"
while read -r for file url sum _; do
  [ "$for" = "$arch" ] || continue
  name=${file%.zip}
  curl -fsSL --retry 3 -o "$out/$file" "$url"
  echo "$sum  $out/$file" | sha256sum --check
  unzip -qo "$out/$file" "$name" -d "$out"
  chmod +x "$out/$name"
done < "$(dirname "$0")/../flatpak/programs.txt"
[ -x "$out/bw" ] && [ -x "$out/op" ]
