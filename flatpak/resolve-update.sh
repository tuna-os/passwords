#!/usr/bin/env bash
# Update resolver for Passwords: the newest vX.Y.Z release and its
# tarballs. Prints { "version", "releaseDate", "sources": [...] } on stdout; logs
# go to stderr. FlatPark downloads the URLs and computes the sha256/size itself.
set -euo pipefail

repo="tuna-os/passwords"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing command: $1" >&2; exit 1; }; }
need curl; need jq

curl -fsSL ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} \
  "https://api.github.com/repos/$repo/releases?per_page=50" \
  | jq -e '
      def asset($arch):
        [.assets[] | select(.name == "tuna-passwords-\($arch).tar.gz") | .browser_download_url]
        | if length == 1 then {filename: "tuna-passwords.tar.gz", arch: $arch, url: .[0]}
          else error("no single \($arch) build in this release") end;
      [.[] | select((.draft or .prerelease) | not)
           | select(.tag_name | test("^v[0-9]+(\\.[0-9]+)*$"))]
      | if length == 0 then error("no stable vX.Y.Z release") else max_by(.published_at) end
      | {version: (.tag_name | sub("^v"; "")), releaseDate: .published_at[:10],
         sources: [asset("x86_64"), asset("aarch64")]}'
