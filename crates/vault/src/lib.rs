//! The password databases of KeePassXC and other KeePass apps: reading, changing and saving them,
//! one-time codes, and making passwords. Nothing here draws anything.

pub mod file;
pub mod generator;
pub mod vault;

pub use keepass::db::{EntryId, GroupId};
