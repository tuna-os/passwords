#!/usr/bin/env bash
# Downloads the programs that Bitwarden and 1Password make, from Bitwarden and 1Password.
# Usage: scripts/get-programs.sh x86_64|aarch64 OUT
set -euo pipefail
out=$2
mkdir -p "$out"
case $1 in
x86_64) bw=bw-oss-linux-2026.11.2.zip bw_sum=c03ed7f6612a39e9850b53db9154358e301679a162b06f31acd428be3fa6bd88 op=amd64 op_sum=1a4ee124f17d306bb280916be7cb51b0ff897944f776f2110d2d19b05b54824c ;;
aarch64) bw=bw-oss-linux-arm64-2026.11.2.zip bw_sum=77edb199cba34305152e1d145704d44d64e175870c67872a054ab4e041e48ebb op=arm64 op_sum=8f16080e2a947bdc41b50c1169eb02c1b8a2aacda5a326ffbc67cc3833182c4a ;;
esac
get() {
  curl -fsSL --retry 3 -o "$out/$1.zip" "$2"
  echo "$3  $out/$1.zip" | sha256sum --check
  unzip -qo "$out/$1.zip" "$1" -d "$out"
  chmod +x "$out/$1"
}
get bw "https://github.com/bitwarden/clients/releases/download/cli-v2026.11.2/$bw" "$bw_sum"
get op "https://cache.agilebits.com/dist/1P/op2/pkg/v2.44.0/op_linux_${op}_v2.44.0.zip" "$op_sum"
