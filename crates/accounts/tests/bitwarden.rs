//! Bitwarden's own `bw` against a server that is made up. `NEED_BW` is the path of `bw`; without it
//! these tests do nothing. The server needs Python's `cryptography`.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command};
use std::time::Duration;

use common::*;
use tuna_accounts::bitwarden::Bitwarden;
use tuna_accounts::*;

struct Server {
    child: Child,
    home: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start() -> Self {
        let home = tempfile::tempdir().unwrap();
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bitwarden-server.py");
        let log = std::fs::File::create(home.path().join("log")).unwrap();
        let child = Command::new("python3")
            .args([script.as_ref(), home.path().as_os_str()])
            .stderr(log)
            .spawn()
            .unwrap();
        let server = Self { child, home };
        for _ in 0..100 {
            if server.home.path().join("url").exists() {
                return server;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the server doesn't start: {}", server.log());
    }

    fn url(&self) -> String {
        std::fs::read_to_string(self.home.path().join("url")).unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.home.path().join("log")).unwrap()
    }
}

struct Trial {
    server: Server,
    service: Bitwarden,
    kept: Kept,
    _folder: tempfile::TempDir,
}

impl Trial {
    fn new() -> Option<Self> {
        let program = std::env::var_os("NEED_BW")?.into();
        let server = Server::start();
        let folder = tempfile::tempdir().unwrap();
        let cert = server.home.path().join("cert.pem");
        let env = [
            ("NODE_EXTRA_CA_CERTS", cert.to_str().unwrap()),
            // The server is on this computer.
            ("HTTPS_PROXY", ""),
            ("https_proxy", ""),
        ];
        let env = env.map(|(name, value)| (name.to_owned(), value.to_owned()));
        Some(Self {
            service: Bitwarden {
                program: Some(program),
                env: env.into(),
            },
            kept: Kept::new(folder.path()),
            server,
            _folder: folder,
        })
    }

    /// Signs in on the test's server, up to what comes after the password.
    fn sign_in(&self, who: &str, password: &str) -> (Box<dyn SignIn>, Next) {
        let mut signing = self.service.sign_in(Box::new(self.kept.clone()));
        assert!(matches!(signing.start(), Ok(Step::Form(_))));
        let email = format!("{who}@example.org");
        let form = [("server", "own"), ("email", &email), ("password", password)];
        let Ok(Step::Form(form)) = signing.answer(answer(&form)) else {
            panic!("it asks for the server");
        };
        assert_eq!(form.fields[0].id, "address");
        let next = signing.answer(answer(&[("address", &self.server.url())]));
        (signing, next)
    }

    fn data(&self) -> String {
        std::fs::read_to_string(self.kept.1.join("data.json")).unwrap()
    }
}

#[test]
fn an_account_lasts_and_opens_again() {
    let Some(trial) = Trial::new() else { return };
    let (mut signing, next) = trial.sign_in("sam", "wrong");
    let problem = refused(next);
    assert_eq!(problem.why, Why::Wrong);
    let next = signing.start();
    assert_eq!(form(next).fields[1].value, "sam@example.org");
    drop(signing);

    let (_, next) = trial.sign_in("sam", PASSWORD);
    let mut account = done(next);
    assert_eq!(account.name(), "sam@example.org");
    assert_eq!(account.state(), State::Open);
    let logins = account.logins();
    let titles: Vec<_> = logins.iter().map(|l| l.title.as_str()).collect();
    assert_eq!(titles, ["Example Bank", "GitHub", "GitLab", "Mail"]);
    let github = &logins[1];
    assert!(github.has_password && github.has_code);
    assert_eq!(github.sites, ["https://github.com"]);
    let secret = account.secret(&github.id, &What::Password, None).unwrap();
    assert_eq!(*secret.text, "gh-Secret,\"1\"");
    let code = account.secret(&github.id, &What::Code, None).unwrap();
    assert!(code.text.len() == 6 && code.left.unwrap() <= 30);
    account.sync().unwrap();
    assert_eq!(account.logins().len(), 4);

    // The bank's login asks again, and the vault stays open whatever is typed.
    let bank = logins[0].id.clone();
    for (password, why) in [(None, "asks"), (Some("wrong"), "wrong")] {
        let problem = account.secret(&bank, &What::Password, password);
        let problem = problem.unwrap_err();
        assert_eq!(problem.why, Why::AskAgain, "{problem}");
        assert!(problem.says.contains(why));
    }
    let secret = account.secret(&bank, &What::Password, Some(PASSWORD));
    assert_eq!(*secret.unwrap().text, "bank-secret-3");
    account.sync().unwrap();

    // Nothing that opens the vault or the account is in the folder.
    let data = trial.data();
    assert!(!data.contains("_token_refreshToken") && !data.contains("_token_accessToken"));
    assert!(!data.contains("gh-Secret") && !data.contains("octocat"));

    // The computer starts again, without a network.
    drop(account);
    let Trial {
        server,
        service,
        kept,
        _folder,
    } = trial;
    let url = server.url();
    drop(server);
    let mut account = service.resume(Box::new(kept.clone())).unwrap();
    assert_eq!(account.state(), State::Locked);
    assert!(account.logins().is_empty());
    assert!(matches!(account.unlock(), Ok(Step::Form(_))));
    let Err(problem) = account.answer(answer(&[("password", "wrong")])) else {
        panic!("it opened");
    };
    assert_eq!(problem.why, Why::Wrong, "{problem} {url}");
    let opened = account.answer(answer(&[("password", PASSWORD)]));
    assert!(matches!(opened, Ok(Step::Done(()))), "{:?}", opened.err());
    assert_eq!(account.logins().len(), 4);
    assert_eq!(account.sync().unwrap_err().why, Why::Offline);
    assert_eq!(account.state(), State::Open);
    account.lock();
    assert_eq!(account.state(), State::Locked);
    account.sign_out();
    assert_eq!(account.state(), State::SignedOut);
}

#[test]
fn codes_are_asked_for_and_asked_again() {
    let Some(trial) = Trial::new() else { return };
    for who in ["app", "new"] {
        let (mut signing, next) = trial.sign_in(who, PASSWORD);
        let asked = form(next);
        assert_eq!(asked.fields[0].id, "code");
        assert_eq!(asked.says.contains("new to Bitwarden"), who == "new");
        let problem = refused(signing.answer(answer(&[("code", "000000")])));
        assert_eq!(
            (problem.why, problem.field.as_deref()),
            (Why::Wrong, Some("code"))
        );
        let account = done(signing.answer(answer(&[("code", "123 456")])));
        assert_eq!(account.state(), State::Open);
    }
}

#[test]
fn a_way_to_confirm_is_picked() {
    let Some(trial) = Trial::new() else { return };
    let (mut signing, next) = trial.sign_in("many", PASSWORD);
    let asked = form(next);
    let Kind::Choice(ways) = &asked.fields[0].kind else {
        panic!("it isn't a choice");
    };
    assert_eq!(ways.len(), 3);
    let asked = form(signing.answer(answer(&[("method", "Email")])));
    assert!(asked.says.contains("sent to your email"));
    let problem = refused(signing.answer(answer(&[("code", "000000")])));
    assert_eq!(problem.why, Why::Wrong);
    done(signing.answer(answer(&[("code", "123456")])));
    assert!(trial.server.log().contains("send-email-login"));
}

#[test]
fn what_cannot_work_says_why() {
    let Some(trial) = Trial::new() else { return };
    let (_, next) = trial.sign_in("duo", PASSWORD);
    assert!(refused(next).says.contains("Duo or a passkey"));

    let mut signing = trial.service.sign_in(Box::new(trial.kept.clone()));
    signing.start().ok().unwrap();
    let problem = refused(signing.answer(answer(&[("email", "sam")])));
    assert_eq!(problem.field.as_deref(), Some("email"));
    let form = [
        ("server", "own"),
        ("email", "sam@example.org"),
        ("password", PASSWORD),
    ];
    signing.answer(answer(&form)).ok().unwrap();
    for (address, why) in [("http://a", Why::Wrong), ("localhost:1", Why::Offline)] {
        let problem = refused(signing.answer(answer(&[("address", address)])));
        assert_eq!(problem.why, why, "{problem}");
    }
    // The same form still stands.
    done(signing.answer(answer(&[("address", &trial.server.url())])));
}

#[test]
fn an_older_server_works() {
    let Some(trial) = Trial::new() else { return };
    let (_, next) = trial.sign_in("old", PASSWORD);
    assert_eq!(done(next).logins().len(), 4);
}

#[test]
fn a_company_signs_in_through_the_browser() {
    let Some(trial) = Trial::new() else { return };
    let mut signing = trial.service.sign_in(Box::new(trial.kept.clone()));
    signing.start().ok().unwrap();
    signing.answer(Answer::Other("sso".into())).ok().unwrap();
    signing.answer(answer(&[("server", "own")])).ok().unwrap();
    let next = signing.answer(answer(&[("address", &trial.server.url())]));
    let Ok(Step::Browser { address, .. }) = next else {
        panic!("it doesn't open the browser: {:?}", next.err());
    };
    assert!(address.starts_with(&trial.server.url()), "{address}");
    let Ok(Step::Browser { .. }) = signing.answer(Answer::Waited) else {
        panic!("it doesn't wait");
    };
    // What the browser does once the company let someone in.
    let part = |name: &str| {
        let (_, rest) = address.split_once(&format!("{name}=")).unwrap();
        rest.split('&').next().unwrap().to_owned()
    };
    let to = part("redirectUri").replace("%3A", ":").replace("%2F", "/");
    let host = to.strip_prefix("http://").unwrap();
    let mut browser = TcpStream::connect(host).unwrap();
    let path = format!("/?code=c&state={}", part("state"));
    write!(browser, "GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n").unwrap();
    let mut page = String::new();
    browser.read_to_string(&mut page).unwrap();
    assert!(page.contains("200"), "{page}");

    let mut next = signing.answer(Answer::Waited);
    while matches!(next, Ok(Step::Browser { .. })) {
        next = signing.answer(Answer::Waited);
    }
    assert_eq!(form(next).fields[0].id, "password");
    assert_eq!(
        refused(signing.answer(answer(&[("password", "no")]))).why,
        Why::Wrong
    );
    let account = done(signing.answer(answer(&[("password", PASSWORD)])));
    assert_eq!(account.logins().len(), 4);
}
