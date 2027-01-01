#!/usr/bin/env bash
# Uses Passwords with a Bitwarden account of a made-up server, as a person would: signs in, closes
# the app, starts it again, and only unlocks. Runs in a session of its own, with GNOME's keyring.
# Usage: xvfb-run -a -s "-screen 0 1100x760x24" dbus-run-session -- scripts/use-account.sh SERVER OUT COMMAND...
# SERVER is the folder the server was started with, and OUT gets pictures.
set -euo pipefail
server=$1 out=$2
shift 2
id=org.tunaos.Passwords
shot() { import -window root "$out/$1.png"; }
found() {
  gdbus call --session -d $id.SearchProvider -o /org/tunaos/Passwords/SearchProvider \
    -m org.gnome.Shell.SearchProvider2.GetInitialResultSet "['gitlab']" 2>/dev/null
}
# Waits until the overview would find the login, which only works with an open account.
finds() {
  for _ in $(seq 60); do
    [[ $(found) == *login/* ]] && return
    sleep 1
  done
  shot failed
  echo "the account isn't open: $(found)" >&2
  exit 1
}
keys() { for key; do xdotool key "$key"; sleep 0.3; done; }
closes() {
  xdotool key alt+F4
  for _ in $(seq 40); do
    gdbus call --session -d org.freedesktop.DBus -o / -m org.freedesktop.DBus.NameHasOwner \
      $id.SearchProvider | grep -q true || return 0
    sleep 0.5
  done
  echo "it didn't close" >&2
  exit 1
}

printf test | gnome-keyring-daemon --unlock --components=secrets > /dev/null
openbox &
sleep 1
"$@" &
sleep 12; shot account-start
# The third button: "Add Account…". Then Bitwarden, the first of the list.
keys Tab Tab Tab Tab Return; sleep 1; shot account-services
keys Return; sleep 2; shot account-sign-in
# The server, above the field that is typed in first: the last of its list.
keys shift+Tab Return; sleep 1; keys End Return; sleep 1; shot account-server
keys Tab; xdotool type "sam@example.org"; keys Tab; xdotool type "correct horse battery"
shot account-typed; keys Return; sleep 3; shot account-address
xdotool type "$(cat "$server/url")"; keys Return
finds; sleep 1; shot account-open
closes
"$@" &
sleep 12; shot account-again
[[ $(found) != *login/* ]] || { echo "it is open without a password" >&2; exit 1; }
xdotool type "correct horse battery"; keys Return
finds; sleep 1; shot account-unlocked
closes
