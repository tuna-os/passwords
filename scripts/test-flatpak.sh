#!/usr/bin/env bash
# Builds Passwords' Flatpak from an archive that scripts/package.sh made, installs it for
# this user, and uses it in its sandbox on a display of its own: unlock a database through the
# document portal, add an entry, close. KeePassXC then has to find the entry. After that, sign in to
# a Bitwarden account of a made-up server on this machine, start the app again, and unlock it.
# Usage: scripts/test-flatpak.sh ARCHIVES OUT   (pictures and the package end up in OUT)
set -euo pipefail
id=org.tunaos.Passwords
if [ "${1:-}" = --inside ]; then
  out=$2 db=$3
  shot() { import -window root "$out/$1.png"; }
  openbox &
  sleep 1
  flatpak run --user --file-forwarding $id @@ "$db" @@ &
  sleep 12; shot unlock
  xdotool type secret; xdotool key Return; sleep 5; shot list
  xdotool key ctrl+n; sleep 1; xdotool type "From the sandbox"; xdotool key ctrl+s; sleep 5; shot entry
  flatpak ps --columns=application | grep -q $id || { echo "it isn't running any more" >&2; exit 1; }
  found=$(gdbus call --session -d $id.SearchProvider -o /org/tunaos/Passwords/SearchProvider \
    -m org.gnome.Shell.SearchProvider2.GetInitialResultSet "['bank']")
  entry=$(sed -n "s/^(\['\([^']*\)'\],)$/\1/p" <<< "$found")
  [ -n "$entry" ] || { echo "the overview would find: $found" >&2; exit 1; }
  gdbus call --session -d $id.SearchProvider -o /org/tunaos/Passwords/SearchProvider \
    -m org.gnome.Shell.SearchProvider2.ActivateResult "$entry" "['bank']" 0
  sleep 1; shot found
  xdotool key alt+F4
  for _ in $(seq 20); do
    flatpak ps --columns=application | grep -q $id || exit 0
    sleep 0.5
  done
  echo "it didn't close" >&2
  exit 1
fi
cd "$(dirname "$0")/.."
archives=$(realpath "$1") out=$(realpath -m "$2")
mkdir -p "$out"
package=$out/package
scripts/flatpark-package.sh "$archives" "$package" http://127.0.0.1:8123
desktop-file-validate "$package/$id.desktop"
appstreamcli validate --no-net "$package/$id.metainfo.xml"

work=$(mktemp -d)
python3 -m http.server -b 127.0.0.1 -d "$archives" 8123 &>"$work/http.log" &
servers=($!)
trap 'kill "${servers[@]}"; rm -rf "$work"' EXIT
flatpak-builder --user --disable-rofiles-fuse --repo="$work/repo" --state-dir="$work/state" \
  --default-branch=stable "$work/build" "$package/$id.yml"
flatpak --user remote-add --if-not-exists --no-gpg-verify passwords-test "file://$work/repo"
flatpak --user install -y --noninteractive --reinstall passwords-test $id
flatpak info --user --show-permissions $id

db=$work/Mine.kdbx
cp crates/vault/tests/data/keepassxc.kdbx "$db"
dbus-run-session -- xvfb-run -a -s "-screen 0 1100x760x24" "$0" --inside "$out" "$db"
echo secret | keepassxc-cli ls -q "$db" | tee "$out/entries.txt"
grep -qx "From the sandbox" "$out/entries.txt"
[ "$(find "$work" -maxdepth 1 -name '*.kdbx*' | wc -l)" = 1 ]

# Both companies' programs start in the sandbox.
for name in bw op; do
  flatpak run --user --command=/app/extra/bin/$name $id --version
done
# The session is kept with a key from the Secret portal, which GNOME's keyring answers.
mkdir -p "$work/bitwarden" "$work/config/xdg-desktop-portal"
printf '[preferred]\ndefault=gtk\norg.freedesktop.impl.portal.Secret=gnome-keyring\n' \
  > "$work/config/xdg-desktop-portal/portals.conf"
python3 crates/accounts/tests/bitwarden-server.py "$work/bitwarden" 2> "$out/bitwarden-server.log" &
servers+=($!)
for _ in $(seq 50); do [ -e "$work/bitwarden/url" ] && break; sleep 0.2; done
XDG_CONFIG_HOME=$work/config xvfb-run -a -s "-screen 0 1100x760x24" dbus-run-session -- \
  scripts/use-account.sh "$work/bitwarden" "$out" \
  flatpak run --user --filesystem="$work/bitwarden:ro" \
  --env=NODE_EXTRA_CA_CERTS="$work/bitwarden/cert.pem" $id
# The session is in the app's own keyring, and the password is nowhere.
kept=~/.var/app/$id
find "$kept" -type f -path '*keyrings*' | grep . > "$out/kept.txt"
if grep -rlF "correct horse battery" "$kept"; then
  echo "the password is in a file" >&2
  exit 1
fi
