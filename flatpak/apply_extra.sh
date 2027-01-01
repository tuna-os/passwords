#!/bin/sh
set -eu

# Runs offline at install time: unpacks the release, which is one program and
# its licences, and the programs of Bitwarden and 1Password.
[ -f tuna-passwords.tar.gz ] || { echo "missing extra-data: tuna-passwords.tar.gz" >&2; exit 1; }

rm -rf tuna-passwords
# --no-same-owner: a system-wide install runs this as root with every capability
# dropped, so restoring recorded owners would fail.
bsdtar --no-same-owner -xf tuna-passwords.tar.gz
[ -x tuna-passwords/tuna-passwords ] || { echo "tuna-passwords missing after unpack" >&2; exit 1; }

rm -rf bin
mkdir bin
for name in bw op; do
  [ -f "$name.zip" ] || { echo "missing extra-data: $name.zip" >&2; exit 1; }
  bsdtar --no-same-owner -xf "$name.zip" -C bin "$name"
  chmod 755 "bin/$name"
done

rm -f tuna-passwords.tar.gz bw.zip op.zip
