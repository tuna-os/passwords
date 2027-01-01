#!/usr/bin/env bash
# Update resolver for Passwords: the newest vX.Y.Z release, its tarballs, and the
# programs of Bitwarden and 1Password that this release was tested with. Prints { "version", "releaseDate", "sources": [...] } on stdout; logs
# go to stderr. FlatPark downloads the URLs and computes the sha256/size itself.
set -euo pipefail

repo="tuna-os/passwords"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing command: $1" >&2; exit 1; }; }
need curl; need jq

get() { curl -fsSL ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} "$1"; }

release=$(get "https://api.github.com/repos/$repo/releases?per_page=50" | jq -e '
  [.[] | select((.draft or .prerelease) | not)
       | select(.tag_name | test("^v[0-9]+(\\.[0-9]+)*$"))]
  | if length == 0 then error("no stable vX.Y.Z release") else max_by(.published_at) end')
programs=$(get "https://raw.githubusercontent.com/$repo/$(jq -r .tag_name <<< "$release")/flatpak/programs.txt" |
  jq -Rn '[inputs | select(test("^(x86_64|aarch64) ")) | split(" ")
    | {filename: .[1], arch: .[0], url: .[2], sha256: .[3], size: (.[4] | tonumber)}]
    | if length == 4 then . else error("not the four programs") end')
jq --argjson programs "$programs" '
  def asset($arch):
    [.assets[] | select(.name == "tuna-passwords-\($arch).tar.gz") | .browser_download_url]
    | if length == 1 then {filename: "tuna-passwords.tar.gz", arch: $arch, url: .[0]}
      else error("no single \($arch) build in this release") end;
  {version: (.tag_name | sub("^v"; "")), releaseDate: .published_at[:10],
   sources: ([asset("x86_64"), asset("aarch64")] + $programs)}' <<< "$release"
