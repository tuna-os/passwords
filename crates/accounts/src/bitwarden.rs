//! Bitwarden, and servers like it, through Bitwarden's own `bw`.
//!
//! `bw` keeps the encrypted vault in `data.json` in the account's folder, and beside it the tokens
//! that make it stay signed in. Those go to the keyring: they are in the file only while `bw` runs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value as Json};
use zeroize::Zeroizing;

use crate::program::{self, Heard, Program, Ran, Talk, field};
use crate::*;

/// The questions of `bw login`, in the order it asks them.
const PASSWORD: usize = 0;
const METHOD: usize = 1;
const CODE: usize = 2;
const DEVICE: usize = 3;
const QUESTIONS: [&str; 4] = [
    "Master password:",
    // The last of its choices, so that all are there.
    "  Cancel",
    "Two-step login code:",
    "New device verification required.",
];
/// Longer than a slow server needs.
const PATIENCE: Duration = Duration::from_secs(60);
const LOOK: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct Bitwarden {
    /// Where `bw` is, if it isn't where it is usually.
    pub program: Option<PathBuf>,
    /// More of its environment, for tests.
    pub env: Vec<(String, String)>,
}

impl Bitwarden {
    fn vault(&self, keep: Box<dyn Keep>) -> Result<Vault, Problem> {
        let Some(path) = self.program.clone().or_else(|| program::find("bw")) else {
            let says = "Bitwarden’s program, which comes with this app, isn’t there. Installing the app again helps.";
            return Err(Problem::new(Why::Other, says));
        };
        let folder = keep.folder()?;
        let mut program = Program::new(&path, &folder);
        program.set("BITWARDENCLI_APPDATA_DIR", &folder);
        for (name, value) in &self.env {
            program.set(name, value);
        }
        Ok(Vault {
            program,
            data: folder.join("data.json"),
            tokens: Map::new(),
            keep,
        })
    }
}

impl Service for Bitwarden {
    fn id(&self) -> &'static str {
        "bitwarden"
    }

    fn name(&self) -> &'static str {
        "Bitwarden"
    }

    fn sign_in(&self, keep: Box<dyn Keep>) -> Box<dyn SignIn> {
        Box::new(Signing {
            vault: self.vault(keep).map(Some),
            typed: Typed::default(),
            at: At::Start,
        })
    }

    fn resume(&self, keep: Box<dyn Keep>) -> Result<Box<dyn Account>, Problem> {
        let mut vault = self.vault(keep)?;
        let over = || Problem::new(Why::SignedOut, "You are signed out of Bitwarden");
        let name = vault.keep.get("name")?.ok_or_else(over)?;
        if let Some(tokens) = vault.keep.get("session")? {
            vault.tokens = serde_json::from_slice(&tokens).map_err(|_| over())?;
        }
        // The app may have been stopped while `bw` ran.
        vault.seal()?;
        if vault.tokens.is_empty() {
            return Err(over());
        }
        Ok(Box::new(Signed {
            vault,
            name: String::from_utf8_lossy(&name).into_owned(),
            open: None,
            over: false,
        }))
    }
}

/// `bw` with its data.
struct Vault {
    program: Program,
    data: PathBuf,
    /// What makes the session last, as it is in `data.json`.
    tokens: Map<String, Json>,
    keep: Box<dyn Keep>,
}

fn is_token(key: &str) -> bool {
    key.ends_with("_token_accessToken") || key.ends_with("_token_refreshToken")
}

impl Vault {
    fn read(&self) -> Map<String, Json> {
        let data = std::fs::read(&self.data).map(Zeroizing::new);
        let read = data
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok());
        read.unwrap_or_default()
    }

    fn write(&self, data: &Map<String, Json>) -> Result<(), Problem> {
        let text = serde_json::to_vec(data).expect("it was JSON");
        program::write(&self.data, &Zeroizing::new(text))
    }

    /// Moves the tokens out of the file.
    fn seal(&mut self) -> Result<(), Problem> {
        let (tokens, rest): (Map<_, _>, Map<_, _>) = self
            .read()
            .into_iter()
            .partition(|(key, value)| is_token(key) && value.is_string());
        if tokens.is_empty() {
            return Ok(());
        }
        if tokens != self.tokens {
            let text = serde_json::to_vec(&tokens).expect("it was JSON");
            self.keep.put("session", &Zeroizing::new(text))?;
            self.tokens = tokens;
        }
        self.write(&rest)
    }

    /// Puts the tokens back for `bw`.
    fn unseal(&self) -> Result<(), Problem> {
        if self.tokens.is_empty() {
            return Ok(());
        }
        let mut data = self.read();
        data.extend(self.tokens.clone());
        self.write(&data)
    }

    fn run(&mut self, args: &[&str], session: Option<&str>) -> Result<Ran, Problem> {
        self.unseal()?;
        let args = [&["--nointeraction"], args].concat();
        // `bw` takes the key of an open vault only here. It opens nothing without the file.
        let ran = self
            .program
            .run(&args, session.map(|key| ("BW_SESSION", key)));
        self.seal()?;
        ran
    }

    /// Opens the vault with the master password.
    fn unlock(&mut self, password: &str) -> Result<Open, Problem> {
        if password.is_empty() {
            return Err(wrong("Type your master password.", "password"));
        }
        let mut ran = self.type_password(password)?;
        // With no network, or an older server, `bw` stops when it can't note the number of a key
        // there. It doesn't try that again for a day.
        if ran.said.contains("KeyIdBackfillError") {
            ran = self.type_password(password)?;
        }
        // Offline, `bw` unlocks but still says that it failed.
        if let Some(key) = key_in(&ran.out) {
            return self.list(key);
        }
        if ran.said.contains("not logged in") {
            return Err(signed_out());
        }
        // The newer of its two ways to unlock only says that the key didn't open.
        let said = ["Invalid master password", "decryption operation failed"];
        if said.iter().any(|said| ran.said.contains(said)) {
            return Err(wrong("The master password is wrong.", "password"));
        }
        Err(problem(&ran.said))
    }

    fn type_password(&mut self, password: &str) -> Result<Ran, Problem> {
        self.unseal()?;
        let ended = self.ask_password(password);
        self.seal()?;
        ended
    }

    fn ask_password(&self, password: &str) -> Result<Ran, Problem> {
        let mut talk = self.program.talk(&["unlock", "--raw"])?;
        match talk.hear(&[QUESTIONS[PASSWORD]], PATIENCE) {
            Heard::Asks(..) => talk.say(password)?,
            Heard::Ended(ran) => return Ok(ran),
            Heard::Nothing => return Err(silent()),
        }
        match talk.hear(&[], PATIENCE) {
            Heard::Ended(ran) => Ok(ran),
            _ => Err(silent()),
        }
    }

    fn list(&mut self, key: Zeroizing<String>) -> Result<Open, Problem> {
        let items = self.get(&["list", "items"], &key)?;
        let folders: Vec<Folder> = self.get(&["list", "folders"], &key)?;
        let folders = folders.into_iter();
        Ok(Open {
            key,
            items,
            folders: folders.filter_map(|f| Some((f.id?, f.name))).collect(),
        })
    }

    fn get<T: serde::de::DeserializeOwned>(
        &mut self,
        args: &[&str],
        key: &str,
    ) -> Result<T, Problem> {
        let ran = self.run(args, Some(key))?;
        let read = serde_json::from_str(&ran.out);
        read.map_err(|e| {
            if ran.out.is_empty() {
                problem(&ran.said)
            } else {
                // Where it is wrong, never what is there.
                let at = format!("Bitwarden’s list can’t be read at {}", e.column());
                Problem::new(Why::Other, at)
            }
        })
    }
}

/// The key of an open vault: 64 bytes in base64.
fn key_in(out: &str) -> Option<Zeroizing<String>> {
    let key = out.trim();
    (key.len() == 88 && key.ends_with("==")).then(|| Zeroizing::new(key.to_owned()))
}

fn wrong(says: &str, field: &str) -> Problem {
    Problem::new(Why::Wrong, says).in_field(field)
}

fn silent() -> Problem {
    Problem::new(Why::Offline, "Bitwarden doesn’t answer. Try again later.")
}

fn signed_out() -> Problem {
    Problem::new(
        Why::SignedOut,
        "Bitwarden has signed you out. Sign in again.",
    )
}

fn problem(said: &str) -> Problem {
    if said.contains("not logged in") {
        return signed_out();
    }
    if program::offline(said) {
        let says = "Bitwarden’s server can’t be reached. Check the network and the address.";
        return Problem::new(Why::Offline, says);
    }
    let says = match program::last_line(said) {
        "" => "Bitwarden’s program stopped without saying why.".to_owned(),
        line => format!("Bitwarden says: {line}"),
    };
    Problem::new(Why::Other, says)
}

/// What was typed while signing in, to ask again only what was wrong.
#[derive(Default)]
struct Typed {
    server: String,
    address: String,
    email: String,
    password: Zeroizing<String>,
    /// The place of the way to sign in that was picked, and its name.
    method: Option<(usize, String)>,
    sso: bool,
}

enum At {
    Start,
    /// The address of an own server.
    Server,
    Sso,
    Methods(Talk, Vec<String>),
    Code(Talk, usize),
    Browser(Talk, String),
    /// Signed in through the browser, and the vault is still locked.
    Password,
}

struct Signing {
    /// Taken once it is done.
    vault: Result<Option<Vault>, Problem>,
    typed: Typed,
    at: At,
}

type Next = Result<Step<Box<dyn Account>>, Problem>;

const SSO_SAYS: &str = "Sign in with your company in the browser, then come back here.";

impl Signing {
    fn vault(&mut self) -> Result<&mut Vault, Problem> {
        match &mut self.vault {
            Ok(vault) => Ok(vault.as_mut().expect("it is done once")),
            Err(problem) => Err(problem.clone()),
        }
    }

    fn server_field(&self) -> Field {
        let servers = [
            ("com", "bitwarden.com"),
            ("eu", "bitwarden.eu"),
            ("own", "My Own Server"),
        ];
        let servers = servers.map(|(id, label)| (id.to_owned(), label.to_owned()));
        let value = match self.typed.server.as_str() {
            "" => "com",
            server => server,
        };
        field("server", "Server", Kind::Choice(servers.into()), value)
    }

    fn first(&mut self) -> Form {
        self.at = At::Start;
        self.typed.sso = false;
        self.typed.method = None;
        Form {
            title: "Sign In to Bitwarden".into(),
            says: "You stay signed in on this computer.".into(),
            fields: vec![
                self.server_field(),
                field("email", "Email", Kind::Text, &self.typed.email),
                field("password", "Master Password", Kind::Secret, ""),
            ],
            go: "Sign In".into(),
            others: vec![("sso".into(), "Use Your Company’s Sign-On".into())],
        }
    }

    /// Asks for the address of an own server, or begins.
    fn server(&mut self) -> Next {
        if self.typed.server != "own" {
            return self.begin();
        }
        self.at = At::Server;
        Ok(Step::Form(Form {
            title: "Your Server".into(),
            says: "The address you open in the browser to see your vault.".into(),
            fields: vec![field("address", "Address", Kind::Text, &self.typed.address)],
            go: "Sign In".into(),
            others: Vec::new(),
        }))
    }

    fn begin(&mut self) -> Next {
        let talk = self.login()?;
        self.go_on(talk, METHOD, PATIENCE)
    }

    /// Starts `bw login`, up to the master password.
    fn login(&mut self) -> Result<Talk, Problem> {
        let address = match self.typed.server.as_str() {
            "eu" => Some("https://vault.bitwarden.eu".to_owned()),
            "own" => Some(self.typed.address.clone()),
            _ => None,
        };
        let (sso, email) = (self.typed.sso, self.typed.email.clone());
        let password = self.typed.password.clone();
        let vault = self.vault()?;
        // Nothing of an attempt before this one may be left.
        vault.tokens.clear();
        vault.write(&Map::new())?;
        if let Some(address) = address {
            let ran = vault.run(&["config", "server", &address], None)?;
            if !ran.ok {
                return Err(problem(&ran.said));
            }
        }
        if sso {
            shim(&vault.data)?;
            let bin = vault.data.with_file_name("bin");
            let mut program = vault.program.clone();
            let path = format!("{}:/app/bin:/usr/bin:/bin", bin.display());
            program.set("PATH", path);
            return program.talk(&["login", "--sso"]);
        }
        let mut talk = vault.program.talk(&["login", "--raw", "--", &email])?;
        match talk.hear(&[QUESTIONS[PASSWORD]], PATIENCE) {
            Heard::Asks(..) => talk.say(&password)?,
            Heard::Ended(ran) => return Err(problem(&ran.said)),
            Heard::Nothing => return Err(silent()),
        }
        Ok(talk)
    }

    /// Goes on to the next question, the first of which is `from`.
    fn go_on(&mut self, mut talk: Talk, from: usize, wait: Duration) -> Next {
        if self.typed.sso {
            return self.browse(talk, None);
        }
        match talk.hear(&QUESTIONS[from..], wait) {
            Heard::Asks(at, said) if from + at == METHOD => {
                let methods = methods(&said);
                let form = methods_form(&methods);
                self.at = At::Methods(talk, methods);
                Ok(Step::Form(form))
            }
            Heard::Asks(at, _) => {
                self.at = At::Code(talk, from + at);
                Ok(Step::Form(self.code_form(from + at)))
            }
            Heard::Ended(ran) => self.ended(ran),
            Heard::Nothing => Err(silent()),
        }
    }

    fn browse(&mut self, mut talk: Talk, known: Option<String>) -> Next {
        let file = self.vault()?.data.with_file_name("address");
        let end = std::time::Instant::now() + PATIENCE;
        loop {
            if let Heard::Ended(ran) = talk.hear(&[], LOOK) {
                let _ = std::fs::remove_file(&file);
                return self.ended(ran);
            }
            let address = known
                .clone()
                .or_else(|| std::fs::read_to_string(&file).ok());
            if let Some(address) = address {
                self.at = At::Browser(talk, address.clone());
                return Ok(Step::Browser {
                    address,
                    says: SSO_SAYS.into(),
                });
            }
            if std::time::Instant::now() > end {
                return Err(silent());
            }
        }
    }

    fn ended(&mut self, ran: Ran) -> Next {
        let at = std::mem::replace(&mut self.at, At::Start);
        self.vault()?.seal()?;
        if !self.vault()?.tokens.is_empty() {
            return match key_in(&ran.out) {
                Some(key) => self.done(key),
                // Signed in, and then something else went wrong.
                None if !self.typed.sso => {
                    let password = self.typed.password.clone();
                    let open = self.vault()?.unlock(&password)?;
                    self.finish(open)
                }
                None => {
                    self.at = At::Password;
                    Ok(Step::Form(password_form()))
                }
            };
        }
        let said = &ran.said;
        if said.contains("Invalid master password") || said.contains("password is incorrect") {
            let says =
                "The email or the master password is wrong, or the account is on another server.";
            return Err(wrong(says, "password"));
        }
        if said.contains("No providers available") {
            let says = "Your account’s second step is Duo or a passkey, and Bitwarden lets other apps use neither. \
                        Add an authenticator app, email or a YubiKey to your account at Bitwarden, then try again.";
            return Err(Problem::new(Why::Other, says));
        }
        if let At::Code(_, which) = at
            && !program::offline(said)
        {
            return Err(self.again(which));
        }
        Err(problem(said))
    }

    /// Gets back to a code that was wrong: `bw` has ended.
    fn again(&mut self, which: usize) -> Problem {
        let back = self.login().and_then(|mut talk| {
            if let Some((at, _)) = self.typed.method {
                match talk.hear(&[QUESTIONS[METHOD]], PATIENCE) {
                    Heard::Asks(..) => pick(&mut talk, at)?,
                    Heard::Ended(ran) => return Err(problem(&ran.said)),
                    Heard::Nothing => return Err(silent()),
                }
            }
            match talk.hear(&[QUESTIONS[which]], PATIENCE) {
                Heard::Asks(..) => Ok(talk),
                Heard::Ended(ran) => Err(problem(&ran.said)),
                Heard::Nothing => Err(silent()),
            }
        });
        match back {
            Ok(talk) => {
                self.at = At::Code(talk, which);
                let says =
                    "The code is wrong or too old. If it came by email, a new one is on its way.";
                wrong(says, "code")
            }
            Err(problem) => problem,
        }
    }

    fn code_form(&self, which: usize) -> Form {
        let method = self.typed.method.as_ref().map(|(_, name)| name.as_str());
        // A YubiKey types 44 letters.
        let (says, kind) = match method {
            _ if which == DEVICE => (
                "This computer is new to Bitwarden. Type the code it sent to your email.",
                Kind::Code,
            ),
            Some("Email") => ("Type the code Bitwarden sent to your email.", Kind::Code),
            Some(name) if name.contains("Yubi") => (
                "Touch your YubiKey while the cursor is in the field.",
                Kind::Text,
            ),
            Some(_) => ("Type the code from your authenticator app.", Kind::Code),
            None => (
                "Type the code from your authenticator app or your email, or touch your YubiKey.",
                Kind::Text,
            ),
        };
        Form {
            title: "Two-Step Sign-In".into(),
            says: says.into(),
            fields: vec![field("code", "Code", kind, "")],
            go: "Continue".into(),
            others: Vec::new(),
        }
    }

    fn done(&mut self, key: Zeroizing<String>) -> Next {
        let vault = self.vault()?;
        let open = vault.list(key)?;
        self.finish(open)
    }

    fn finish(&mut self, open: Open) -> Next {
        let vault = self.vault()?;
        let status = vault.run(&["status"], None)?;
        let status: Status = serde_json::from_str(&status.out).unwrap_or_default();
        let name = status.user_email.unwrap_or_else(|| "Bitwarden".into());
        vault.keep.put("name", name.as_bytes())?;
        let vault = self.vault.as_mut().ok().and_then(Option::take);
        Ok(Step::Done(Box::new(Signed {
            vault: vault.expect("it is done once"),
            name,
            open: Some(open),
            over: false,
        })))
    }

    fn form(&mut self, answer: &Answer) -> Next {
        match std::mem::replace(&mut self.at, At::Start) {
            At::Start => {
                self.typed.server = answer.of("server").to_owned();
                self.typed.email = answer.of("email").trim().to_owned();
                self.typed.password = Zeroizing::new(answer.of("password").to_owned());
                self.typed.method = None;
                if !self.typed.email.contains('@') {
                    return Err(wrong("Type the email address of your account.", "email"));
                }
                if self.typed.password.is_empty() {
                    return Err(wrong("Type your master password.", "password"));
                }
                self.server()
            }
            At::Sso => {
                self.typed.server = answer.of("server").to_owned();
                self.server()
            }
            At::Server => {
                let typed = answer.of("address").trim().trim_end_matches('/');
                let address = match typed.split_once("://") {
                    Some(_) => typed.to_owned(),
                    None => format!("https://{typed}"),
                };
                self.at = At::Server;
                let host = address.strip_prefix("https://").unwrap_or_default();
                if host.is_empty() || host.contains(char::is_whitespace) {
                    let says = "Type an address like https://vault.example.org.";
                    return Err(wrong(says, "address"));
                }
                self.typed.address = address;
                let next = self.begin();
                // Whatever is wrong now, it is asked on this form.
                if next.is_err() {
                    self.at = At::Server;
                }
                next
            }
            At::Methods(mut talk, methods) => {
                let way = answer.of("method");
                let Some(at) = methods.iter().position(|m| m == way) else {
                    self.at = At::Methods(talk, methods);
                    return Err(wrong("Pick one.", "method"));
                };
                self.typed.method = Some((at, methods[at].clone()));
                pick(&mut talk, at)?;
                self.go_on(talk, CODE, PATIENCE)
            }
            At::Code(mut talk, which) => {
                let code = answer.of("code").split_whitespace().collect::<String>();
                if code.is_empty() {
                    self.at = At::Code(talk, which);
                    return Err(wrong("Type the code.", "code"));
                }
                talk.say(&code)?;
                match talk.hear(&QUESTIONS[which + 1..], PATIENCE) {
                    Heard::Ended(ran) => {
                        self.at = At::Code(talk, which);
                        self.ended(ran)
                    }
                    Heard::Asks(at, _) => {
                        let which = which + 1 + at;
                        self.at = At::Code(talk, which);
                        Ok(Step::Form(self.code_form(which)))
                    }
                    Heard::Nothing => Err(silent()),
                }
            }
            At::Password => {
                self.at = At::Password;
                let open = self.vault()?.unlock(answer.of("password"))?;
                self.finish(open)
            }
            At::Browser(talk, address) => self.browse(talk, Some(address)),
        }
    }
}

impl SignIn for Signing {
    fn start(&mut self) -> Next {
        self.vault()?;
        Ok(Step::Form(self.first()))
    }

    fn answer(&mut self, answer: Answer) -> Next {
        match answer {
            Answer::Back => self.start(),
            Answer::Other(_) => {
                self.typed.sso = true;
                self.at = At::Sso;
                Ok(Step::Form(Form {
                    title: "Sign In with Your Company".into(),
                    says: "Your browser opens your company’s sign-in page.".into(),
                    fields: vec![self.server_field()],
                    go: "Open Browser".into(),
                    others: Vec::new(),
                }))
            }
            Answer::Waited => match std::mem::replace(&mut self.at, At::Start) {
                At::Browser(talk, address) => self.browse(talk, Some(address)),
                _ => self.start(),
            },
            Answer::Form(_) => self.form(&answer),
        }
    }
}

/// `bw` opens the browser with `xdg-open`. This one tells the app the address instead.
fn shim(data: &Path) -> Result<(), Problem> {
    use std::os::unix::fs::PermissionsExt;
    let bin = data.with_file_name("bin");
    let file = data.with_file_name("address");
    let _ = std::fs::remove_file(&file);
    let open = bin.join("xdg-open");
    let script = "#!/bin/sh\nprintf %s \"$1\" > \"$HOME/address.new\" && mv \"$HOME/address.new\" \"$HOME/address\"\n";
    let made = std::fs::create_dir_all(&bin)
        .and_then(|()| std::fs::write(&open, script))
        .and_then(|()| std::fs::set_permissions(&open, PermissionsExt::from_mode(0o700)));
    made.map_err(|e| Problem::new(Why::Other, format!("The browser can’t be asked: {e}")))
}

/// The names in the list that `bw` shows, without "Cancel".
fn methods(said: &str) -> Vec<String> {
    let list = said.rsplit("Two-step login method:").next().unwrap_or("");
    let names = list
        .lines()
        .skip(1)
        .map(|line| line.trim_matches(|c: char| c == '❯' || c.is_whitespace()));
    names
        .take_while(|name| !name.starts_with('─') && *name != "Cancel")
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

fn methods_form(methods: &[String]) -> Form {
    let ways = methods.iter().map(|m| (m.clone(), m.clone())).collect();
    let first = methods.first().map_or("", String::as_str);
    Form {
        title: "Two-Step Sign-In".into(),
        says: "Choose how to confirm that it’s you.".into(),
        fields: vec![field("method", "Use", Kind::Choice(ways), first)],
        go: "Continue".into(),
        others: Vec::new(),
    }
}

fn pick(talk: &mut Talk, at: usize) -> Result<(), Problem> {
    talk.press(&"\u{1b}[B".repeat(at))?;
    talk.say("")
}

fn password_form() -> Form {
    Form {
        title: "Unlock Bitwarden".into(),
        says: String::new(),
        fields: vec![field("password", "Master Password", Kind::Secret, "")],
        go: "Unlock".into(),
        others: Vec::new(),
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Status {
    user_email: Option<String>,
    status: String,
}

#[derive(Deserialize)]
struct Folder {
    id: Option<String>,
    name: String,
}

type Text = Option<Zeroizing<String>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    id: String,
    name: String,
    folder_id: Option<String>,
    notes: Text,
    #[serde(default)]
    reprompt: u8,
    login: Option<LoginPart>,
    card: Option<HashMap<String, Text>>,
    identity: Option<HashMap<String, Text>>,
    ssh_key: Option<HashMap<String, Text>>,
    #[serde(default)]
    fields: Option<Vec<Custom>>,
}

#[derive(Deserialize)]
struct LoginPart {
    username: Text,
    password: Text,
    totp: Text,
    uris: Option<Vec<Uri>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
}

#[derive(Deserialize)]
struct Custom {
    name: Option<String>,
    value: Text,
    #[serde(rename = "type")]
    kind: u8,
}

const HIDDEN: u8 = 1;
const YES_OR_NO: u8 = 2;
const LINKED: u8 = 3;

/// A line of a card, an identity or a key: its name there, its label, and whether it is a secret.
const PARTS: &[(&str, &str, bool)] = &[
    ("cardholderName", "Name on the Card", false),
    ("brand", "Brand", false),
    ("number", "Number", true),
    ("expMonth", "Expires, Month", false),
    ("expYear", "Expires, Year", false),
    ("code", "Security Code", true),
    ("title", "Title", false),
    ("firstName", "First Name", false),
    ("middleName", "Middle Name", false),
    ("lastName", "Last Name", false),
    ("username", "Username", false),
    ("company", "Company", false),
    ("email", "Email", false),
    ("phone", "Phone", false),
    ("address1", "Address", false),
    ("address2", "Address, Line 2", false),
    ("address3", "Address, Line 3", false),
    ("postalCode", "Postal Code", false),
    ("city", "City", false),
    ("state", "State", false),
    ("country", "Country", false),
    ("ssn", "Social Security Number", true),
    ("passportNumber", "Passport Number", true),
    ("licenseNumber", "Licence Number", true),
    ("publicKey", "Public Key", false),
    ("keyFingerprint", "Fingerprint", false),
    ("privateKey", "Private Key", true),
];

fn filled(text: &Text) -> Option<&Zeroizing<String>> {
    text.as_ref().filter(|text| !text.is_empty())
}

impl Item {
    fn parts(
        &self,
    ) -> impl Iterator<Item = (&'static str, &'static str, bool, &Zeroizing<String>)> {
        let all = self.card.as_ref().or(self.identity.as_ref());
        let all = all.or(self.ssh_key.as_ref());
        PARTS.iter().filter_map(move |(name, label, secret)| {
            let text = filled(all?.get(*name)?)?;
            Some((*name, *label, *secret, text))
        })
    }

    fn details(&self) -> Vec<Detail> {
        let mut lines = Vec::new();
        let mut line = |label: &str, value| {
            lines.push(Detail {
                label: label.to_owned(),
                value,
            });
        };
        if let Some(login) = &self.login {
            if let Some(name) = filled(&login.username) {
                line("Username", Value::Text(name.to_string()));
            }
            if filled(&login.password).is_some() {
                line("Password", Value::Secret(What::Password));
            }
            if filled(&login.totp).is_some() {
                line("One-Time Code", Value::Secret(What::Code));
            }
            for site in self.sites() {
                line("Website", Value::Site(site));
            }
        }
        for (name, label, secret, text) in self.parts() {
            line(
                label,
                match secret {
                    true => Value::Secret(What::Field(name.to_owned())),
                    false => Value::Text(text.to_string()),
                },
            );
        }
        for (at, custom) in self.fields.iter().flatten().enumerate() {
            let label = custom.name.as_deref().unwrap_or("Field");
            let Some(text) = filled(&custom.value).filter(|_| custom.kind != LINKED) else {
                continue;
            };
            line(
                label,
                match custom.kind {
                    HIDDEN => Value::Secret(What::Field(at.to_string())),
                    YES_OR_NO if text.as_str() == "true" => Value::Text("Yes".into()),
                    YES_OR_NO => Value::Text("No".into()),
                    _ => Value::Text(text.to_string()),
                },
            );
        }
        if let Some(notes) = filled(&self.notes) {
            line("Notes", Value::Notes(notes.to_string()));
        }
        lines
    }

    fn sites(&self) -> Vec<String> {
        let uris = self
            .login
            .iter()
            .flat_map(|login| login.uris.iter().flatten());
        uris.filter_map(|uri| uri.uri.clone()).collect()
    }

    fn field(&self, id: &str) -> Option<&Zeroizing<String>> {
        if let Ok(at) = id.parse::<usize>() {
            return filled(&self.fields.as_ref()?.get(at)?.value);
        }
        self.parts().find(|part| part.0 == id).map(|part| part.3)
    }
}

/// An unlocked vault.
struct Open {
    key: Zeroizing<String>,
    items: Vec<Item>,
    folders: HashMap<String, String>,
}

struct Signed {
    vault: Vault,
    name: String,
    open: Option<Open>,
    /// The server ended the session.
    over: bool,
}

impl Signed {
    fn note<T>(&mut self, done: Result<T, Problem>) -> Result<T, Problem> {
        if let Err(problem) = &done
            && problem.why == Why::SignedOut
        {
            self.over = true;
            self.open = None;
        }
        done
    }

    fn item(&self, id: &str) -> Result<&Item, Problem> {
        let Some(open) = &self.open else {
            return Err(Problem::new(Why::Other, "Bitwarden is locked."));
        };
        let gone = || Problem::new(Why::Other, "It isn’t in Bitwarden any more.");
        open.items.iter().find(|i| i.id == id).ok_or_else(gone)
    }
}

impl Account for Signed {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn state(&self) -> State {
        match &self.open {
            _ if self.over => State::SignedOut,
            Some(_) => State::Open,
            None => State::Locked,
        }
    }

    fn unlock(&mut self) -> Result<Step<()>, Problem> {
        if self.over {
            return Err(signed_out());
        }
        Ok(Step::Form(password_form()))
    }

    fn answer(&mut self, answer: Answer) -> Result<Step<()>, Problem> {
        if !matches!(answer, Answer::Form(_)) {
            return self.unlock();
        }
        let opened = self.vault.unlock(answer.of("password"));
        self.open = Some(self.note(opened)?);
        Ok(Step::Done(()))
    }

    fn lock(&mut self) {
        self.open = None;
        // The key is gone with that. This also makes it worthless.
        let _ = self.vault.run(&["lock"], None);
    }

    fn sync(&mut self) -> Result<(), Problem> {
        let Some(open) = &self.open else {
            return Ok(());
        };
        let key = open.key.clone();
        let ran = self.vault.run(&["sync"], Some(&key));
        let ran = self.note(ran)?;
        if !ran.ok {
            let status = self.vault.run(&["status"], None)?;
            let status: Status = serde_json::from_str(&status.out).unwrap_or_default();
            let why = match status.status.as_str() {
                "unauthenticated" => signed_out(),
                _ => problem(&ran.said),
            };
            return self.note(Err(why));
        }
        let listed = self.vault.list(key);
        self.open = Some(self.note(listed)?);
        Ok(())
    }

    fn logins(&self) -> Vec<Login> {
        let Some(open) = &self.open else {
            return Vec::new();
        };
        let logins = open.items.iter().map(|item| {
            let login = item.login.as_ref();
            let name = login.and_then(|login| filled(&login.username));
            Login {
                id: item.id.clone(),
                title: item.name.clone(),
                username: name.map(|name| name.to_string()).unwrap_or_default(),
                sites: item.sites(),
                folder: (item.folder_id.as_ref()).and_then(|id| open.folders.get(id).cloned()),
                has_password: login.is_some_and(|login| filled(&login.password).is_some()),
                has_code: login.is_some_and(|login| filled(&login.totp).is_some()),
            }
        });
        logins.collect()
    }

    fn details(&mut self, id: &str) -> Result<Vec<Detail>, Problem> {
        Ok(self.item(id)?.details())
    }

    fn secret(&mut self, id: &str, what: &What, password: Option<&str>) -> Result<Secret, Problem> {
        if self.item(id)?.reprompt != 0 {
            let Some(password) = password else {
                let says = "This login asks for your master password again.";
                return Err(Problem::new(Why::AskAgain, says));
            };
            // A new key takes the place of the old one.
            let opened = self.vault.unlock(password);
            self.open = Some(self.note(opened).map_err(|problem| match problem.why {
                Why::Wrong => Problem::new(Why::AskAgain, problem.says),
                _ => problem,
            })?);
        }
        let item = self.item(id)?;
        let text = match what {
            What::Password => item.login.as_ref().and_then(|l| filled(&l.password)),
            What::Field(field) => item.field(field),
            What::Code => return self.code(id),
        };
        let Some(text) = text.cloned() else {
            return Err(Problem::new(Why::Other, "It isn’t in Bitwarden any more."));
        };
        Ok(Secret { text, left: None })
    }

    fn sign_out(&mut self) {
        self.open = None;
        self.over = true;
        let _ = self.vault.run(&["logout"], None);
        self.vault.tokens.clear();
    }
}

impl Signed {
    fn code(&mut self, id: &str) -> Result<Secret, Problem> {
        let item = self.item(id)?;
        let login = item.login.as_ref();
        let period = login
            .and_then(|l| filled(&l.totp))
            .and_then(|totp| program::period(totp))
            .unwrap_or(30);
        let key = self.open.as_ref().map(|open| open.key.clone());
        let ran = self
            .vault
            .run(&["get", "totp", id], key.as_ref().map(|k| k.as_str()))?;
        let text = Zeroizing::new(ran.out.trim().to_owned());
        if text.is_empty() {
            return Err(problem(&ran.said));
        }
        Ok(Secret {
            text,
            left: Some(program::left(period)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ways_are_read_from_the_list() {
        let said = "? Two-step login method: (Use arrow keys)\n❯ Authenticator App \n  Yubico OTP Security Key \n  Email \n  ──────────────\n  Cancel ";
        let ways = ["Authenticator App", "Yubico OTP Security Key", "Email"];
        assert_eq!(methods(said), ways);
    }
}
