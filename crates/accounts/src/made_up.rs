//! A service that isn't there, with every kind of step. The password is "secret", the code "123456".

use crate::*;

pub struct MadeUp;

impl Service for MadeUp {
    fn id(&self) -> &'static str {
        "made-up"
    }

    fn name(&self) -> &'static str {
        "Example Vault"
    }

    fn sign_in(&self, keep: Box<dyn Keep>) -> Box<dyn SignIn> {
        Box::new(Signing {
            keep: Some(keep),
            address: String::new(),
            asked: 0,
        })
    }

    fn resume(&self, keep: Box<dyn Keep>) -> Result<Box<dyn Account>, Problem> {
        let Some(session) = keep.get("session")? else {
            return Err(Problem::new(Why::SignedOut, "You are signed out"));
        };
        let address = String::from_utf8_lossy(&session).into_owned();
        Ok(Box::new(Kept {
            address,
            open: false,
        }))
    }
}

struct Signing {
    keep: Option<Box<dyn Keep>>,
    address: String,
    /// How often waiting was asked about.
    asked: u32,
}

fn field(id: &str, label: &str, kind: Kind) -> Field {
    Field {
        id: id.into(),
        label: label.into(),
        kind,
        value: String::new(),
        optional: false,
    }
}

fn check(answer: &Answer) -> Result<(), Problem> {
    if answer.of("password") == "secret" {
        return Ok(());
    }
    Err(Problem::new(Why::Wrong, "The password is wrong").in_field("password"))
}

impl Signing {
    fn first(&self) -> Form {
        let servers = [("com", "example.com"), ("own", "My Own Server")];
        let servers = servers.map(|(id, label)| (id.to_owned(), label.to_owned()));
        let mut server = field("server", "Server", Kind::Choice(servers.into()));
        server.value = "com".into();
        Form {
            title: "Sign In to Example Vault".into(),
            says: "You stay signed in on this computer.".into(),
            fields: vec![
                server,
                field("address", "Email", Kind::Text),
                field("password", "Master Password", Kind::Secret),
            ],
            go: "Sign In".into(),
            others: vec![("device".into(), "Approve on Another Device".into())],
        }
    }

    fn done(&mut self) -> Result<Step<Box<dyn Account>>, Problem> {
        let keep = self.keep.take().expect("it is done once");
        keep.put("session", self.address.as_bytes())?;
        Ok(Step::Done(Box::new(Kept {
            address: self.address.clone(),
            open: true,
        })))
    }

    fn wait() -> Step<Box<dyn Account>> {
        Step::Wait {
            says: "Approve this on a device where you are signed in.".into(),
            code: Some("maple-otter-stone".into()),
        }
    }
}

impl SignIn for Signing {
    fn start(&mut self) -> Result<Step<Box<dyn Account>>, Problem> {
        Ok(Step::Form(self.first()))
    }

    fn answer(&mut self, answer: Answer) -> Result<Step<Box<dyn Account>>, Problem> {
        match &answer {
            Answer::Back => self.start(),
            Answer::Other(_) => {
                self.address = "alex@example.org".into();
                Ok(Self::wait())
            }
            Answer::Waited => {
                self.asked += 1;
                if self.asked < 2 {
                    return Ok(Self::wait());
                }
                self.done()
            }
            Answer::Form(_) if !answer.of("code").is_empty() => {
                if answer.of("code") != "123456" {
                    let problem = Problem::new(Why::Wrong, "The code is wrong");
                    return Err(problem.in_field("code"));
                }
                self.done()
            }
            Answer::Form(_) => {
                check(&answer)?;
                self.address = answer.of("address").to_owned();
                Ok(Step::Form(Form {
                    title: "Two-Step Sign-In".into(),
                    says: "Type the code from your authenticator app.".into(),
                    fields: vec![field("code", "Code", Kind::Code)],
                    go: "Continue".into(),
                    others: Vec::new(),
                }))
            }
        }
    }
}

struct Kept {
    address: String,
    open: bool,
}

impl Account for Kept {
    fn name(&self) -> String {
        self.address.clone()
    }

    fn state(&self) -> State {
        if self.open {
            State::Open
        } else {
            State::Locked
        }
    }

    fn unlock(&mut self) -> Result<Step<()>, Problem> {
        Ok(Step::Form(Form {
            title: "Unlock".into(),
            fields: vec![field("password", "Master Password", Kind::Secret)],
            go: "Unlock".into(),
            ..Form::default()
        }))
    }

    fn answer(&mut self, answer: Answer) -> Result<Step<()>, Problem> {
        check(&answer)?;
        self.open = true;
        Ok(Step::Done(()))
    }

    fn lock(&mut self) {
        self.open = false;
    }

    fn sync(&mut self) -> Result<(), Problem> {
        Ok(())
    }

    fn logins(&self) -> Vec<Login> {
        if !self.open {
            return Vec::new();
        }
        let all = [
            ("1", "Codeberg", "alex", "https://codeberg.org", "Work"),
            ("2", "Train Tickets", "alex@example.org", "", "Travel"),
            ("3", "Water Company", "1182-77", "", ""),
        ];
        let logins = all.map(|(id, title, username, site, folder)| Login {
            id: id.into(),
            title: title.into(),
            username: username.into(),
            sites: [site]
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| (*s).into())
                .collect(),
            folder: Some(folder.to_owned()).filter(|f| !f.is_empty()),
            has_password: true,
            has_code: id == "1",
        });
        logins.into()
    }

    fn details(&mut self, id: &str) -> Result<Vec<Detail>, Problem> {
        let all = self.logins();
        let Some(login) = all.iter().find(|l| l.id == id) else {
            return Err(Problem::new(Why::Other, "It isn’t there any more"));
        };
        let line = |label: &str, value| Detail {
            label: label.into(),
            value,
        };
        let mut lines = vec![
            line("Username", Value::Text(login.username.clone())),
            line("Password", Value::Secret(What::Password)),
        ];
        if login.has_code {
            lines.push(line("One-Time Code", Value::Secret(What::Code)));
        }
        lines.extend(
            login
                .sites
                .iter()
                .map(|s| line("Website", Value::Site(s.clone()))),
        );
        lines.push(line("PIN", Value::Secret(What::Field("pin".into()))));
        lines.push(line("Notes", Value::Notes("Renew every March.".into())));
        Ok(lines)
    }

    fn secret(&mut self, id: &str, what: &What, password: Option<&str>) -> Result<Secret, Problem> {
        if !self.open {
            return Err(Problem::new(Why::Other, "The account is locked"));
        }
        // The water company is a login that asks again.
        match password {
            _ if id != "3" => {}
            None => {
                let says = "This login asks for your master password again.";
                return Err(Problem::new(Why::AskAgain, says));
            }
            Some("secret") => {}
            Some(_) => return Err(Problem::new(Why::AskAgain, "The password is wrong")),
        }
        let (text, left) = match what {
            What::Password => (format!("made-up-password-{id}"), None),
            What::Code => ("492039".into(), Some(17)),
            What::Field(_) => ("4711".into(), None),
        };
        let text = Zeroizing::new(text);
        Ok(Secret { text, left })
    }

    fn sign_out(&mut self) {
        self.open = false;
    }
}
