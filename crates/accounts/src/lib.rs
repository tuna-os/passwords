//! Accounts of password services, such as Bitwarden and 1Password.
//!
//! A service says what to ask someone and what its logins are. It draws nothing: the app turns a
//! [`Step`] into a screen. Everything here may block. The app calls an account from a thread of its
//! own, one call at a time.

pub mod bitwarden;
pub mod keep;
#[cfg(feature = "made-up")]
pub mod made_up;
pub mod onepassword;
mod program;

use std::fmt;
use std::sync::Arc;

pub use keep::Keep;
pub use zeroize::Zeroizing;

/// Every service the app offers.
pub fn services() -> Vec<Arc<dyn Service>> {
    vec![
        Arc::new(bitwarden::Bitwarden::default()),
        Arc::new(onepassword::OnePassword::default()),
    ]
}

/// A kind of account.
pub trait Service: Send + Sync {
    /// Kept with an account, so it never changes: "bitwarden".
    fn id(&self) -> &'static str;
    /// The name people know: "Bitwarden".
    fn name(&self) -> &'static str;
    /// Begins signing in. What has to last goes in `keep`, which is empty.
    fn sign_in(&self, keep: Box<dyn Keep>) -> Box<dyn SignIn>;
    /// An account that is signed in, from what it put in `keep`. It starts locked, and this doesn't
    /// wait for the network.
    fn resume(&self, keep: Box<dyn Keep>) -> Result<Box<dyn Account>, Problem>;
}

/// Signing in, one step after the other. Dropping it gives up.
pub trait SignIn: Send {
    fn start(&mut self) -> Result<Step<Box<dyn Account>>, Problem>;
    /// Goes on from the last step. After a [`Problem`] that step is asked again.
    fn answer(&mut self, answer: Answer) -> Result<Step<Box<dyn Account>>, Problem>;
}

/// An account that is signed in.
pub trait Account: Send {
    /// What tells it from another account of the service: an address, usually.
    fn name(&self) -> String;
    /// The app asks after every call, and now and then: an account may lock by itself.
    fn state(&self) -> State;
    /// What it takes to unlock. With [`Step::Done`] it is open.
    fn unlock(&mut self) -> Result<Step<()>, Problem>;
    fn answer(&mut self, answer: Answer) -> Result<Step<()>, Problem>;
    /// Forgets every key and login in memory. It stays signed in.
    fn lock(&mut self);
    /// Gets what changed elsewhere.
    fn sync(&mut self) -> Result<(), Problem>;
    /// Everything there is, without secrets.
    fn logins(&self) -> Vec<Login>;
    /// What a login has. A secret is only named.
    fn details(&mut self, id: &str) -> Result<Vec<Detail>, Problem>;
    /// `password` is what was typed again after a refusal with [`Why::AskAgain`].
    fn secret(&mut self, id: &str, what: &What, password: Option<&str>) -> Result<Secret, Problem>;
    /// Ends the session with the service too, if it can be reached. The app then empties its
    /// [`Keep`].
    fn sign_out(&mut self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Open,
    Locked,
    /// The session is over: this account has to be added again.
    SignedOut,
}

/// What has to happen next.
pub enum Step<T> {
    Form(Form),
    /// Someone goes on in the browser. The app opens the address, then answers with
    /// [`Answer::Waited`]; that call returns once the browser is done, or with this step again.
    Browser {
        address: String,
        says: String,
    },
    /// Something has to be approved elsewhere. Answered like `Browser`. `code` is what to compare.
    Wait {
        says: String,
        code: Option<String>,
    },
    Done(T),
}

/// Things to fill in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Form {
    pub title: String,
    pub says: String,
    pub fields: Vec<Field>,
    /// The button that goes on: "Sign In".
    pub go: String,
    /// Other ways, as an id and the words of a button: "Use a Security Key".
    pub others: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub id: String,
    pub label: String,
    pub kind: Kind,
    /// What is in it at first.
    pub value: String,
    pub optional: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    Secret,
    /// A code that is typed once.
    Code,
    /// One of these ids, each with its label.
    Choice(Vec<(String, String)>),
    Switch,
}

pub enum Answer {
    /// The fields of the form by id. A switch is "true" or "false".
    Form(Vec<(String, Zeroizing<String>)>),
    /// The id of another way.
    Other(String),
    /// Waits for what happens elsewhere, for a few seconds at most, so that it can be given up.
    Waited,
    /// Gives up waiting, and goes back to the step before.
    Back,
}

impl Answer {
    /// What was typed in a field, or nothing.
    pub fn of(&self, id: &str) -> &str {
        let Self::Form(fields) = self else {
            return "";
        };
        let field = fields.iter().find(|(field, _)| field == id);
        field.map_or("", |(_, text)| text.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub why: Why,
    /// A sentence for the person, without a secret.
    pub says: String,
    /// The field it is about.
    pub field: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// What was typed is wrong.
    Wrong,
    /// The service can't be reached. What is already here still works.
    Offline,
    /// The session is over, and only signing in again helps.
    SignedOut,
    /// This login wants the master password again before it shows a secret.
    AskAgain,
    Other,
}

impl Problem {
    pub fn new(why: Why, says: impl Into<String>) -> Self {
        let says = says.into();
        Self {
            why,
            says,
            field: None,
        }
    }

    pub fn in_field(self, id: &str) -> Self {
        Self {
            field: Some(id.to_owned()),
            ..self
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.says)
    }
}

/// A login in a list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Login {
    pub id: String,
    pub title: String,
    pub username: String,
    /// Addresses it is for.
    pub sites: Vec<String>,
    /// The folder or vault it is in.
    pub folder: Option<String>,
    pub has_password: bool,
    pub has_code: bool,
}

/// A line of a login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    pub label: String,
    pub value: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Site(String),
    Notes(String),
    /// Asked for with [`Account::secret`].
    Secret(What),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Password,
    /// The one-time code of now.
    Code,
    /// Another field, by an id of the service.
    Field(String),
}

pub struct Secret {
    pub text: Zeroizing<String>,
    /// How long a code still works, in seconds.
    pub left: Option<u64>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}
