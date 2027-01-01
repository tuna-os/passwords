//! What the tests of both services need.

use std::path::{Path, PathBuf};

use tuna_accounts::keep::InMemory;
use tuna_accounts::*;

pub const PASSWORD: &str = "correct horse battery";

/// Keeps secrets in memory, and the rest in a folder.
#[derive(Clone)]
pub struct Kept(pub InMemory, pub PathBuf);

impl Kept {
    pub fn new(folder: &Path) -> Self {
        Self(InMemory::default(), folder.to_owned())
    }
}

impl Keep for Kept {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Problem> {
        self.0.get(name)
    }
    fn put(&self, name: &str, data: &[u8]) -> Result<(), Problem> {
        self.0.put(name, data)
    }
    fn delete(&self, name: &str) -> Result<(), Problem> {
        self.0.delete(name)
    }
    fn folder(&self) -> Result<PathBuf, Problem> {
        Ok(self.1.clone())
    }
    fn clear(&self) -> Result<(), Problem> {
        self.0.clear()
    }
}

pub type Next = Result<Step<Box<dyn Account>>, Problem>;

pub fn answer(fields: &[(&str, &str)]) -> Answer {
    let fields = fields.iter();
    let typed = |(id, text): &(&str, &str)| (id.to_string(), Zeroizing::new(text.to_string()));
    Answer::Form(fields.map(typed).collect())
}

pub fn form(next: Next) -> Form {
    match next {
        Ok(Step::Form(form)) => form,
        Ok(Step::Done(_)) => panic!("it is done already"),
        Ok(_) => panic!("it isn't a form"),
        Err(problem) => panic!("{problem}"),
    }
}

pub fn done(next: Next) -> Box<dyn Account> {
    match next {
        Ok(Step::Done(account)) => account,
        Ok(Step::Form(form)) => panic!("it asks for {:?}", form.fields),
        Ok(_) => panic!("it waits"),
        Err(problem) => panic!("{problem}"),
    }
}

pub fn refused(next: Next) -> Problem {
    match next {
        Err(problem) => problem,
        Ok(_) => panic!("it went on"),
    }
}
