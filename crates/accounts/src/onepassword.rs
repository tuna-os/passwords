//! 1Password, through its own `op`, signed in by itself: 1Password's app isn't needed.
//!
//! `op` keeps an account's Secret Key in a file named `config`. That goes to the keyring: it is in
//! the account's folder only while `op` runs. Nothing else lasts, so the logins need a network.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::program::{self, Heard, Program, Ran, Talk, field};
use crate::*;

/// The questions of `op`, in the order it asks them.
const QUESTIONS: [&str; 3] = [
    "Enter the Secret Key",
    "Enter the password",
    "authentication code",
];
const KEY: usize = 0;
const PASSWORD: usize = 1;
const CODE: usize = 2;
const PATIENCE: Duration = Duration::from_secs(60);
/// 1Password ends a session that wasn't used for 30 minutes.
const SESSION: Duration = Duration::from_secs(29 * 60);

#[derive(Default)]
pub struct OnePassword {
    /// Where `op` is, if it isn't where it is usually.
    pub program: Option<PathBuf>,
    /// More of its environment, for tests.
    pub env: Vec<(String, String)>,
}

impl OnePassword {
    fn vault(&self, keep: Box<dyn Keep>) -> Result<Vault, Problem> {
        let Some(path) = self.program.clone().or_else(|| program::find("op")) else {
            let says = "1Password’s program, which comes with this app, isn’t there. Installing the app again helps.";
            return Err(Problem::new(Why::Other, says));
        };
        let folder = keep.folder()?;
        let mut program = Program::new(&path, &folder);
        // No process of its own stays behind, and 1Password's app isn't asked.
        program.set("OP_CACHE", "false");
        program.set("OP_BIOMETRIC_UNLOCK_ENABLED", "false");
        program.set("XDG_RUNTIME_DIR", &folder);
        for (name, value) in &self.env {
            program.set(name, value);
        }
        Ok(Vault {
            program,
            config: folder.join("config"),
            sealed: Zeroizing::default(),
            keep,
        })
    }
}

impl Service for OnePassword {
    fn id(&self) -> &'static str {
        "1password"
    }

    fn name(&self) -> &'static str {
        "1Password"
    }

    fn sign_in(&self, keep: Box<dyn Keep>) -> Box<dyn SignIn> {
        Box::new(Signing {
            vault: self.vault(keep).map(Some),
            typed: Typed::default(),
            talk: None,
        })
    }

    fn resume(&self, keep: Box<dyn Keep>) -> Result<Box<dyn Account>, Problem> {
        let mut vault = self.vault(keep)?;
        let over = || Problem::new(Why::SignedOut, "You are signed out of 1Password.");
        let name = vault.keep.get("name")?.ok_or_else(over)?;
        vault.sealed = vault.keep.get("session")?.ok_or_else(over)?;
        // The app may have been stopped while `op` ran.
        vault.seal()?;
        Ok(Box::new(Signed {
            vault,
            name: String::from_utf8_lossy(&name).into_owned(),
            open: None,
            talk: None,
        }))
    }
}

/// `op` with its one account.
struct Vault {
    program: Program,
    config: PathBuf,
    /// What is in `config`.
    sealed: Zeroizing<Vec<u8>>,
    keep: Box<dyn Keep>,
}

impl Vault {
    /// Moves the file to the keyring.
    fn seal(&mut self) -> Result<(), Problem> {
        let Ok(config) = std::fs::read(&self.config).map(Zeroizing::new) else {
            return Ok(());
        };
        if config != self.sealed {
            self.keep.put("session", &config)?;
            self.sealed = config;
        }
        let removed = std::fs::remove_file(&self.config);
        removed.map_err(|e| Problem::new(Why::Other, format!("It can’t be kept: {e}")))
    }

    fn unseal(&self) -> Result<(), Problem> {
        if self.sealed.is_empty() {
            return Ok(());
        }
        program::write(&self.config, &self.sealed)
    }

    fn with<'a>(&'a self, args: &[&'a str]) -> Vec<&'a str> {
        let folder = self.config.parent().and_then(|folder| folder.to_str());
        [args, &["--config", folder.unwrap_or(".")]].concat()
    }

    fn run(&mut self, args: &[&str], session: &Session) -> Result<Ran, Problem> {
        self.unseal()?;
        let secret = Some((session.name.as_str(), session.token.as_str()));
        let ran = self.program.run(&self.with(args), secret);
        self.seal()?;
        ran
    }

    fn get<T: DeserializeOwned>(&mut self, args: &[&str], session: &Session) -> Result<T, Problem> {
        let args = [args, &["--format", "json"]].concat();
        let ran = self.run(&args, session)?;
        if !ran.ok {
            return Err(problem(&ran.said));
        }
        let read = serde_json::from_str(&ran.out);
        read.map_err(|e| {
            // Where it is wrong, never what is there.
            let at = format!("1Password’s answer can’t be read at {}", e.column());
            Problem::new(Why::Other, at)
        })
    }

    fn list(&mut self, session: Session) -> Result<Open, Problem> {
        let items = self.get(&["item", "list"], &session)?;
        let used = Instant::now();
        Ok(Open {
            session,
            items,
            used,
        })
    }

    /// Starts opening the account that is known here.
    fn sign_in(&self, password: &str) -> Result<Talk, Problem> {
        if password.is_empty() {
            return Err(wrong("Type your account password.", "password"));
        }
        self.unseal()?;
        let mut talk = self.program.talk(&self.with(&["signin", "--force"]))?;
        hear(&mut talk, PASSWORD)?;
        talk.say(password)?;
        Ok(talk)
    }
}

/// Waits for one question.
fn hear(talk: &mut Talk, question: usize) -> Result<(), Problem> {
    match talk.hear(&[QUESTIONS[question]], PATIENCE) {
        Heard::Asks(..) => Ok(()),
        Heard::Ended(ran) => Err(problem(&ran.said)),
        Heard::Nothing => Err(silent()),
    }
}

/// What `op` does after the password: it asks for a code, or is done.
enum After {
    Code(Talk),
    Open(Session),
}

fn after(mut talk: Talk, from: usize) -> Result<After, Problem> {
    match talk.hear(&QUESTIONS[from..], PATIENCE) {
        Heard::Asks(..) => Ok(After::Code(talk)),
        Heard::Nothing => Err(silent()),
        Heard::Ended(ran) => match Session::read(&ran.out) {
            Some(session) => Ok(After::Open(session)),
            None if from > CODE && !program::offline(&ran.said) => {
                let says = "The code is wrong or too old. Go back and sign in again.";
                Err(wrong(says, "code"))
            }
            None => Err(problem(&ran.said)),
        },
    }
}

/// What opens the account for half an hour, and the variable `op` looks for it in.
struct Session {
    name: String,
    token: Zeroizing<String>,
}

impl Session {
    /// From `export OP_SESSION_…="…"`.
    fn read(out: &str) -> Option<Self> {
        let mut lines = out.lines().filter_map(|line| {
            let (name, token) = line.trim().strip_prefix("export ")?.split_once('=')?;
            let token = token.trim_matches(|c| matches!(c, '"' | '\'' | ';'));
            (name.starts_with("OP_SESSION") && !token.is_empty()).then(|| Self {
                name: name.to_owned(),
                token: Zeroizing::new(token.to_owned()),
            })
        });
        lines.next()
    }
}

fn wrong(says: &str, field: &str) -> Problem {
    Problem::new(Why::Wrong, says).in_field(field)
}

fn silent() -> Problem {
    Problem::new(Why::Offline, "1Password doesn’t answer. Try again later.")
}

/// A line of `op` without "[ERROR] 2027/01/01 12:00:00".
fn message(said: &str) -> &str {
    let line = program::last_line(said);
    match line.strip_prefix("[ERROR] ") {
        Some(rest) => rest.splitn(3, ' ').nth(2).unwrap_or(rest),
        None => line,
    }
}

fn locked_itself(said: &str) -> bool {
    let said = said.to_lowercase();
    [
        "session expired",
        "not currently signed in",
        "not signed in",
    ]
    .iter()
    .any(|word| said.contains(word))
}

fn problem(said: &str) -> Problem {
    if program::offline(said) {
        let says = "1Password can’t be reached. Check the network and the sign-in address.";
        return Problem::new(Why::Offline, says);
    }
    if locked_itself(said) {
        return Problem::new(Why::Other, "1Password has locked itself. Unlock it again.");
    }
    let says = match message(said) {
        "" => "1Password’s program stopped without saying why.".to_owned(),
        line => format!("1Password says: {line}"),
    };
    Problem::new(Why::Other, says)
}

#[derive(Default)]
struct Typed {
    address: String,
    email: String,
    key: Zeroizing<String>,
}

struct Signing {
    /// Taken once it is done.
    vault: Result<Option<Vault>, Problem>,
    typed: Typed,
    /// It waits for a code.
    talk: Option<Talk>,
}

type Next = Result<Step<Box<dyn Account>>, Problem>;

impl Signing {
    fn vault(&mut self) -> Result<&mut Vault, Problem> {
        match &mut self.vault {
            Ok(vault) => Ok(vault.as_mut().expect("it is done once")),
            Err(problem) => Err(problem.clone()),
        }
    }

    fn first(&mut self) -> Form {
        self.talk = None;
        let address = match self.typed.address.as_str() {
            "" => "my.1password.com",
            address => address,
        };
        Form {
            title: "Sign In to 1Password".into(),
            says: "You find the address and the Secret Key in your Emergency Kit, and in 1Password on a \
                   phone or computer where you are signed in. They are asked for only this once."
                .into(),
            fields: vec![
                field("address", "Sign-In Address", Kind::Text, address),
                field("email", "Email", Kind::Text, &self.typed.email),
                field("key", "Secret Key", Kind::Secret, &self.typed.key),
                field("password", "Account Password", Kind::Secret, ""),
            ],
            go: "Sign In".into(),
            others: Vec::new(),
        }
    }

    fn add(&mut self, answer: &Answer) -> Next {
        let address = answer.of("address").trim().trim_end_matches('/');
        let address = address.strip_prefix("https://").unwrap_or(address);
        let email = answer.of("email").trim();
        let key = answer.of("key").trim();
        let password = answer.of("password");
        self.typed = Typed {
            address: address.to_owned(),
            email: email.to_owned(),
            key: Zeroizing::new(key.to_owned()),
        };
        let word = |text: &str| !text.contains(char::is_whitespace) && !text.starts_with('-');
        if !address.contains('.') || !word(address) {
            let says = "Type an address like my.1password.com.";
            return Err(wrong(says, "address"));
        }
        if !email.contains('@') || !word(email) {
            return Err(wrong("Type the email address of your account.", "email"));
        }
        if !key.to_ascii_uppercase().starts_with("A3-") {
            let says = "A Secret Key starts with A3 and has dashes.";
            return Err(wrong(says, "key"));
        }
        if password.is_empty() {
            return Err(wrong("Type your account password.", "password"));
        }
        let vault = self.vault()?;
        // Nothing of an attempt before this one may be left.
        vault.sealed = Zeroizing::default();
        let _ = std::fs::remove_file(&vault.config);
        let args = [
            "account",
            "add",
            "--signin",
            "--address",
            address,
            "--email",
            email,
        ];
        let mut talk = vault.program.talk(&vault.with(&args))?;
        hear(&mut talk, KEY).map_err(|problem| match problem.says.contains("sign-in address") {
            true if problem.why != Why::Offline => wrong(
                "This isn’t an address of 1Password. It looks like my.1password.com.",
                "address",
            ),
            _ => problem,
        })?;
        talk.say(key)?;
        hear(&mut talk, PASSWORD)?;
        talk.say(password)?;
        let next = after(talk, CODE).map_err(|problem| match problem.why {
            Why::Other => {
                let says = format!("The Secret Key, the email or the password is wrong. {problem}");
                wrong(&says, "password")
            }
            _ => problem,
        });
        self.go_on(next?)
    }

    fn go_on(&mut self, after: After) -> Next {
        let session = match after {
            After::Code(talk) => {
                self.talk = Some(talk);
                return Ok(Step::Form(code_form()));
            }
            After::Open(session) => session,
        };
        let name = self.typed.email.clone();
        let vault = self.vault()?;
        vault.seal()?;
        let open = vault.list(session)?;
        vault.keep.put("name", name.as_bytes())?;
        let vault = self.vault.as_mut().ok().and_then(Option::take);
        Ok(Step::Done(Box::new(Signed {
            vault: vault.expect("it is done once"),
            name,
            open: Some(open),
            talk: None,
        })))
    }
}

fn code_form() -> Form {
    Form {
        title: "Two-Step Sign-In".into(),
        says: "Type the code from your authenticator app.".into(),
        fields: vec![field("code", "Code", Kind::Code, "")],
        go: "Continue".into(),
        others: Vec::new(),
    }
}

/// Types the code, which has to be there.
fn say_code(mut talk: Talk, answer: &Answer) -> Result<After, Problem> {
    let code = answer.of("code").split_whitespace().collect::<String>();
    talk.say(&code)?;
    after(talk, CODE + 1)
}

fn no_code(talk: &Option<Talk>, answer: &Answer) -> Result<(), Problem> {
    if talk.is_some() && answer.of("code").trim().is_empty() {
        return Err(wrong("Type the code.", "code"));
    }
    Ok(())
}

impl SignIn for Signing {
    fn start(&mut self) -> Next {
        self.vault()?;
        Ok(Step::Form(self.first()))
    }

    fn answer(&mut self, answer: Answer) -> Next {
        if !matches!(answer, Answer::Form(_)) {
            return self.start();
        }
        no_code(&self.talk, &answer)?;
        let Some(talk) = self.talk.take() else {
            // After a wrong code only the whole form helps.
            if answer.of("address").is_empty() && answer.of("email").is_empty() {
                return self.start();
            }
            return self.add(&answer);
        };
        self.go_on(say_code(talk, &answer)?)
    }
}

#[derive(Deserialize)]
struct Item {
    id: String,
    title: String,
    #[serde(default)]
    category: String,
    vault: Option<Named>,
    /// The user name of a login.
    #[serde(default)]
    additional_information: String,
    #[serde(default)]
    urls: Vec<Url>,
}

#[derive(Deserialize)]
struct Named {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct Url {
    href: String,
}

/// An item with its secrets, for as long as it takes to show one.
#[derive(Deserialize)]
struct Whole {
    #[serde(default)]
    urls: Vec<Url>,
    #[serde(default)]
    fields: Vec<Part>,
}

#[derive(Deserialize)]
struct Part {
    id: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    value: Zeroizing<String>,
    totp: Option<Zeroizing<String>>,
}

impl Part {
    fn what(&self) -> Option<What> {
        match (self.purpose.as_str(), self.kind.as_str()) {
            ("PASSWORD", _) => Some(What::Password),
            (_, "OTP") => Some(What::Code),
            (_, "CONCEALED" | "CREDIT_CARD_NUMBER") => Some(What::Field(self.id.clone())),
            _ => None,
        }
    }
}

impl Whole {
    fn details(&self) -> Vec<Detail> {
        let filled = self.fields.iter().filter(|part| !part.value.is_empty());
        let parts = filled.map(|part| {
            let value = match part.what() {
                Some(what) => Value::Secret(what),
                None if part.purpose == "NOTES" => Value::Notes(part.value.to_string()),
                None if part.kind == "URL" => Value::Site(part.value.to_string()),
                None => Value::Text(part.value.to_string()),
            };
            let label = match (part.purpose.as_str(), part.kind.as_str()) {
                ("USERNAME", _) => "Username".to_owned(),
                ("PASSWORD", _) => "Password".to_owned(),
                ("NOTES", _) => "Notes".to_owned(),
                (_, "OTP") => "One-Time Code".to_owned(),
                _ if part.label.is_empty() => "Field".to_owned(),
                _ => part.label.clone(),
            };
            Detail { label, value }
        });
        let sites = self.urls.iter().map(|url| Detail {
            label: "Website".into(),
            value: Value::Site(url.href.clone()),
        });
        let (notes, mut lines): (Vec<_>, Vec<_>) =
            parts.partition(|detail| matches!(detail.value, Value::Notes(_)));
        lines.extend(sites);
        lines.extend(notes);
        lines
    }
}

/// An unlocked account.
struct Open {
    session: Session,
    items: Vec<Item>,
    used: Instant,
}

struct Signed {
    vault: Vault,
    name: String,
    open: Option<Open>,
    /// It waits for a code to unlock.
    talk: Option<Talk>,
}

impl Signed {
    fn whole(&mut self, id: &str) -> Result<Whole, Problem> {
        let shut = || Problem::new(Why::Other, "1Password is locked.");
        let open = self.open.as_mut().ok_or_else(shut)?;
        if !open.items.iter().any(|item| item.id == id) {
            return Err(Problem::new(Why::Other, "It isn’t in 1Password any more."));
        }
        let whole = self.vault.get(&["item", "get", id], &open.session);
        open.used = Instant::now();
        self.note(whole)
    }

    fn note<T>(&mut self, done: Result<T, Problem>) -> Result<T, Problem> {
        if let Err(problem) = &done
            && locked_itself_says(problem)
        {
            self.open = None;
        }
        done
    }

    fn go_on(&mut self, after: After) -> Result<Step<()>, Problem> {
        match after {
            After::Code(talk) => {
                self.talk = Some(talk);
                Ok(Step::Form(code_form()))
            }
            After::Open(session) => {
                self.vault.seal()?;
                self.open = Some(self.vault.list(session)?);
                Ok(Step::Done(()))
            }
        }
    }
}

fn locked_itself_says(problem: &Problem) -> bool {
    problem.says.starts_with("1Password has locked itself")
}

impl Account for Signed {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn state(&self) -> State {
        match &self.open {
            Some(open) if open.used.elapsed() < SESSION => State::Open,
            _ => State::Locked,
        }
    }

    fn unlock(&mut self) -> Result<Step<()>, Problem> {
        self.talk = None;
        self.open = None;
        Ok(Step::Form(Form {
            title: "Unlock 1Password".into(),
            says: String::new(),
            fields: vec![field("password", "Account Password", Kind::Secret, "")],
            go: "Unlock".into(),
            others: Vec::new(),
        }))
    }

    fn answer(&mut self, answer: Answer) -> Result<Step<()>, Problem> {
        if !matches!(answer, Answer::Form(_)) {
            return self.unlock();
        }
        no_code(&self.talk, &answer)?;
        let next = match self.talk.take() {
            Some(talk) => say_code(talk, &answer),
            None => {
                let talk = self.vault.sign_in(answer.of("password"));
                talk.and_then(|talk| after(talk, CODE))
                    .map_err(|problem| match problem.why {
                        Why::Other => {
                            wrong(&format!("The password is wrong. {problem}"), "password")
                        }
                        _ => problem,
                    })
            }
        };
        if next.is_err() {
            self.vault.seal()?;
        }
        self.go_on(next?)
    }

    fn lock(&mut self) {
        self.talk = None;
        if let Some(open) = self.open.take() {
            let _ = self.vault.run(&["signout"], &open.session);
        }
        let _ = self.vault.seal();
    }

    fn sync(&mut self) -> Result<(), Problem> {
        let Some(open) = &mut self.open else {
            return Ok(());
        };
        let items = self.vault.get(&["item", "list"], &open.session);
        let items = self.note(items)?;
        if let Some(open) = &mut self.open {
            open.items = items;
            open.used = Instant::now();
        }
        Ok(())
    }

    fn logins(&self) -> Vec<Login> {
        if self.state() != State::Open {
            return Vec::new();
        }
        let items = self.open.iter().flat_map(|open| &open.items);
        let logins = items.map(|item| {
            let login = item.category == "LOGIN";
            let username = match login {
                true => item.additional_information.trim_matches('—').to_owned(),
                false => String::new(),
            };
            Login {
                id: item.id.clone(),
                title: item.title.clone(),
                username,
                sites: item.urls.iter().map(|url| url.href.clone()).collect(),
                folder: item.vault.as_ref().map(|vault| vault.name.clone()),
                has_password: login || item.category == "PASSWORD",
                // The list doesn't say.
                has_code: false,
            }
        });
        logins.collect()
    }

    fn details(&mut self, id: &str) -> Result<Vec<Detail>, Problem> {
        Ok(self.whole(id)?.details())
    }

    fn secret(&mut self, id: &str, what: &What, _: Option<&str>) -> Result<Secret, Problem> {
        let whole = self.whole(id)?;
        let mut parts = whole.fields.into_iter();
        let part = parts.find(|part| part.what().as_ref() == Some(what));
        let gone = || Problem::new(Why::Other, "It isn’t in 1Password any more.");
        let part = part.ok_or_else(gone)?;
        if *what != What::Code {
            let text = part.value;
            return Ok(Secret { text, left: None });
        }
        let period = program::period(&part.value).unwrap_or(30);
        Ok(Secret {
            text: part.totp.ok_or_else(gone)?,
            left: Some(program::left(period)),
        })
    }

    fn sign_out(&mut self) {
        self.lock();
        // The account is only in the file, which goes with the keyring's copy.
        self.vault.sealed = Zeroizing::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_read_with_its_name() {
        let out = "export OP_SESSION_ABC=\"t0k-en_\"\n# This command is meant to be used with your shell's eval function.\n";
        let session = Session::read(out).unwrap();
        assert_eq!(
            (session.name.as_str(), session.token.as_str()),
            ("OP_SESSION_ABC", "t0k-en_")
        );
        assert!(Session::read("export OP_SESSION_ABC=\"\"").is_none());
        assert!(Session::read("export LD_PRELOAD=\"x\"").is_none());
    }

    #[test]
    fn a_message_has_no_time() {
        let said = "[ERROR] 2027/01/01 12:00:00 (401) Unauthorized: wrong\n";
        assert_eq!(message(said), "(401) Unauthorized: wrong");
    }
}
