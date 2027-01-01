# Working on Passwords

- It holds people's passwords: never lose what is in a file. `crates/vault` keeps what it doesn't
  know, reads a save back before it replaces the file, and has `keepassxc-cli` check the result.
- No secret in a log, a title, a search result or the saved settings.
- Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and
  `NEED_KEEPASSXC=1 cargo test --workspace` before a commit.
- Pictures in `data/screenshots` come from `--snap` with the made-up database in `app/src/scenes.rs`.
  Take them again when what they show changes.
- Something the interface needs for any app belongs in rune-adwaita.
- Keep the README, `RELEASE.md` and the metainfo true to what the app does.
