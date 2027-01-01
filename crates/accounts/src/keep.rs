//! What an account leaves for the next time the app runs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use oo7::{Keyring, Secret};
use zeroize::Zeroizing;

use crate::{Problem, Why};

/// Small secrets of one account, such as what makes a session last, by name.
pub trait Keep: Send {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Problem>;
    fn put(&self, name: &str, data: &[u8]) -> Result<(), Problem>;
    fn delete(&self, name: &str) -> Result<(), Problem>;
    /// A folder for larger things. It isn't encrypted, so what is secret has to be already.
    fn folder(&self) -> Result<PathBuf, Problem>;
    /// Removes everything.
    fn clear(&self) -> Result<(), Problem>;
}

const APP: &str = "org.tunaos.Passwords";

/// Keeps things in the keyring of the desktop. In a sandbox that is a file which only a key from
/// the Secret portal opens.
pub struct InKeyring {
    account: String,
    folder: PathBuf,
}

impl InKeyring {
    /// `account` names the account for good. `data` is the folder that holds the accounts' own.
    pub fn new(account: &str, data: &Path) -> Self {
        Self {
            account: account.to_owned(),
            folder: data.join(account),
        }
    }

    fn within<T>(
        &self,
        f: impl AsyncFnOnce(&Keyring) -> Result<T, oo7::Error>,
    ) -> Result<T, Problem> {
        let done = async_io::block_on(async {
            let keyring = Keyring::new().await?;
            keyring.unlock().await?;
            f(&keyring).await
        });
        done.map_err(|e| {
            let says = format!("The keyring of this computer can’t be used: {e}");
            Problem::new(Why::Other, says)
        })
    }

    fn of<'a>(&'a self, name: &'a str) -> HashMap<&'a str, &'a str> {
        HashMap::from([("app", APP), ("account", &self.account), ("name", name)])
    }
}

impl Keep for InKeyring {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Problem> {
        self.within(async |keyring| {
            let found = keyring.search_items(&self.of(name)).await?;
            let Some(item) = found.first() else {
                return Ok(None);
            };
            let secret = item.secret().await?;
            Ok(Some(Zeroizing::new(secret.as_bytes().to_vec())))
        })
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<(), Problem> {
        self.within(async |keyring| {
            let secret = Secret::from(data);
            let label = "An account in Passwords";
            let of = self.of(name);
            keyring.create_item(label, &of, secret, true).await
        })
    }

    fn delete(&self, name: &str) -> Result<(), Problem> {
        self.within(async |keyring| keyring.delete(&self.of(name)).await)
    }

    fn folder(&self) -> Result<PathBuf, Problem> {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        let made = builder.recursive(true).mode(0o700).create(&self.folder);
        made.map_err(|e| Problem::new(Why::Other, format!("There is nowhere to keep it: {e}")))?;
        Ok(self.folder.clone())
    }

    fn clear(&self) -> Result<(), Problem> {
        // The folder is this account's alone: `new` put the name of the account in it.
        if !self.account.is_empty() && self.folder.exists() {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
        let of = HashMap::from([("app", APP), ("account", self.account.as_str())]);
        self.within(async |keyring| {
            for item in keyring.search_items(&of).await? {
                item.delete().await?;
            }
            Ok(())
        })
    }
}

/// Keeps things for as long as it lives, for tests.
#[derive(Clone, Default)]
pub struct InMemory(Arc<Mutex<HashMap<String, Vec<u8>>>>);

impl InMemory {
    pub fn is_empty(&self) -> bool {
        self.0.lock().is_ok_and(|kept| kept.is_empty())
    }
}

impl Keep for InMemory {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Problem> {
        let kept = self.0.lock().expect("no test panicked with it");
        Ok(kept.get(name).cloned().map(Zeroizing::new))
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<(), Problem> {
        let mut kept = self.0.lock().expect("no test panicked with it");
        kept.insert(name.to_owned(), data.to_vec());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), Problem> {
        self.0
            .lock()
            .expect("no test panicked with it")
            .remove(name);
        Ok(())
    }

    fn folder(&self) -> Result<PathBuf, Problem> {
        Err(Problem::new(Why::Other, "There is no folder in memory"))
    }

    fn clear(&self) -> Result<(), Problem> {
        self.0.lock().expect("no test panicked with it").clear();
        Ok(())
    }
}
