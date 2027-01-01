//! Passwords: opens and edits the databases of KeePassXC, and shows accounts of password services.
//! Made with rune-adwaita.

mod account_pages;
pub mod accounts;
pub mod app;
mod pages;
pub mod scenes;
mod search;
mod session;
pub mod store;
mod ticker;

#[cfg(test)]
mod tests;
