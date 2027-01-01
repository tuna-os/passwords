# Passwords

Opens, edits and makes the password databases of [KeePassXC](https://keepassxc.org) and other
KeePass apps, and shows the logins of Bitwarden and 1Password accounts. It isn't made by the KeePassXC
team, Bitwarden or 1Password.

![An entry with its one-time code](data/screenshots/entry.png)

`cargo run -p tuna-passwords -- [FILE]`, or `--snap out.png --scene entry --settle` for a picture with
a made-up database.

## What it does with a file

- It opens KDBX 3.1 and 4, with a password, a key file or both. Saving writes KDBX 4; it asks before
  it turns a 3.1 file into one.
- What it doesn't know stays as it was: passkeys, the settings of KeePassXC's browser add-on, icons,
  auto-type and custom data. `crates/vault/tests/keepassxc.rs` has KeePassXC's own `keepassxc-cli` check that.
- A save is read back before it replaces the file, and then replaces it in one step.
- If another program changed the file in the meantime, it asks: keep that, replace it, or save a copy.
  It can't merge two databases; KeePassXC can.
- New databases use Argon2d with 64 MiB and 10 passes.

It locks after 10 minutes without use and with the screen, unless an edit isn't saved. What it copies
is cleared after 30 seconds and marked as a secret for clipboard managers.

On GNOME and Tuna Desktop, the overview finds the logins of the open database by title, user name or
website, and opens the one you choose. It is off until you turn it on in Settings, Search. A locked
database gives nothing, and no secret is ever in a result.

## Bitwarden and 1Password

The app runs each company's own program, `bw` and `op`, out of sight, and shows its questions as
forms. Accounts can be read, not changed. The Flatpak downloads both programs from the companies when
it is installed; `flatpak/programs.txt` says which. `op` isn't open source.

| | Bitwarden | 1Password |
|---|---|---|
| Signing in, once | Email, master password, and a code from an app, an email or a YubiKey; or the company's sign-on | Address, email, Secret Key, password, and a code |
| Own or EU server | Yes | By its address |
| After a restart | Master password | Account password |
| Locks by itself | No, the app locks it | After 30 minutes without use |
| Without a network | Everything that was there | Nothing |

- A password is typed to the program on a terminal of its own. It is never on a command line or in an
  environment, and is not kept. The key of an open Bitwarden vault is in the environment of `bw`, which
  takes it no other way.
- What makes a session last (Bitwarden's tokens, 1Password's Secret Key) is in the keyring. Only while
  a program runs is it also in the account's folder, which others can't read.
- `bw` can't use Duo or a passkey as the second step, nor approve from another device.

## What it doesn't do

Filling in passwords in a browser, hardware keys (YubiKey), auto-type, an SSH agent, the Secret
Service, Steam's codes, and merging. Passkeys are shown, not used.

## Working on it

| | |
|---|---|
| `app` | The window, on [rune-adwaita](https://github.com/hanthor/rune-adwaita) |
| `crates/accounts` | Accounts of password services: what one has to do, where its session is kept, Bitwarden and 1Password |
| `crates/vault` | Databases, one-time codes and the password generator, with no interface |
| `data`, `flatpak` | The desktop files, and the package for FlatPark |

`cargo test --workspace` runs all tests. Those that ask KeePassXC itself are passed over when
`keepassxc-cli` isn't installed, unless `NEED_KEEPASSXC` is set. Those that use
Bitwarden's and 1Password's programs want them in `NEED_BW` and `NEED_OP`; `scripts/get-programs.sh`
downloads both. They talk to a server that is made up, or to nobody. `scripts/package.sh dist` and
`scripts/test-flatpak.sh dist out` build the Flatpak and use it in its sandbox on a display of its own,
also with a Bitwarden account of the made-up server. `scripts/use-account.sh` does that part without a
Flatpak.

## Releasing

1. Set the version in `Cargo.toml`, and describe it in `RELEASE.md` and the metainfo.
2. Run the CI workflow on `main` with "Publish" on. It builds for x86_64 and aarch64, uses the
   Flatpak in its sandbox, makes the `vX.Y.Z` tag, and publishes the archives.
3. [FlatPark](https://flatpark.org) finds the new version by itself. For the first one, and when
   `flatpak/` or `data/` changed, `flatpark-package.tar.gz` of the release has what belongs in its
   `registry/org.tunaos.Passwords`.
