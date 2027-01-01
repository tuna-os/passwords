//! 1Password against a stand-in for its `op`. With `NEED_OP`, the path of the real one, that has to
//! ask the same questions. It gets a proxy that isn't there, so it talks to nobody.

mod common;

use std::os::unix::fs::PermissionsExt;

use common::*;
use tuna_accounts::onepassword::OnePassword;
use tuna_accounts::*;

fn folder() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    std::fs::set_permissions(folder.path(), PermissionsExt::from_mode(0o700)).unwrap();
    folder
}

fn service() -> OnePassword {
    let program = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/op").into();
    OnePassword {
        program: Some(program),
        ..OnePassword::default()
    }
}

fn typed(email: &str, key: &str, password: &str) -> Answer {
    let address = ("address", "https://my.1password.com/");
    answer(&[
        address,
        ("email", email),
        ("key", key),
        ("password", password),
    ])
}

#[test]
fn an_account_lasts_and_opens_again() {
    let folder = folder();
    let kept = Kept::new(folder.path());
    let mut signing = service().sign_in(Box::new(kept.clone()));
    assert_eq!(form(signing.start()).fields[0].value, "my.1password.com");
    let wrong = [
        (typed("sam", "A3-TEST", PASSWORD), "email"),
        (typed("sam@example.org", "TEST", PASSWORD), "key"),
        (typed("sam@example.org", "A3-TEST", ""), "password"),
        (typed("sam@example.org", "A3-TEST", "no"), "password"),
        (typed("sam@example.org", "A3-OTHER", PASSWORD), "password"),
    ];
    for (answer, field) in wrong {
        let problem = refused(signing.answer(answer));
        assert_eq!(
            (problem.why, problem.field.as_deref()),
            (Why::Wrong, Some(field))
        );
    }
    let mut account = done(signing.answer(typed("sam@example.org", "A3-TEST", PASSWORD)));
    assert_eq!(account.name(), "sam@example.org");
    let logins = account.logins();
    assert_eq!((logins.len(), logins[0].username.as_str()), (2, "octocat"));
    assert_eq!(logins[0].folder.as_deref(), Some("Private"));

    let details = account.details("abc").unwrap();
    let labels: Vec<_> = details.iter().map(|d| d.label.as_str()).collect();
    let wanted = [
        "Username",
        "Password",
        "One-Time Code",
        "recovery",
        "Website",
        "Notes",
    ];
    assert_eq!(labels, wanted);
    let secret = account.secret("abc", &What::Password, None).unwrap();
    assert_eq!(*secret.text, "hunter,\"2");
    let code = account.secret("abc", &What::Code, None).unwrap();
    assert!(*code.text == *"654321" && code.left.is_some());
    let other = account.secret("abc", &What::Field("x1".into()), None);
    assert_eq!(*other.unwrap().text, "r-1");

    // The Secret Key is in no file, and the next start knows the account.
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
    drop(account);
    let mut account = service().resume(Box::new(kept)).unwrap();
    assert_eq!(account.state(), State::Locked);
    account.unlock().ok().unwrap();
    let refused = account.answer(answer(&[("password", "no")]));
    assert_eq!(refused.err().unwrap().why, Why::Wrong);
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
    let opened = account.answer(answer(&[("password", PASSWORD)]));
    assert!(matches!(opened, Ok(Step::Done(()))), "{:?}", opened.err());
    account.sync().unwrap();
    account.lock();
    assert_eq!(account.state(), State::Locked);
}

#[test]
fn a_code_is_asked_for() {
    let folder = folder();
    let kept = Kept::new(folder.path());
    let mut signing = service().sign_in(Box::new(kept.clone()));
    let first = || typed("code@example.org", "A3-TEST", PASSWORD);
    let asked = form(signing.answer(first()));
    assert_eq!(asked.fields[0].id, "code");
    let problem = refused(signing.answer(answer(&[("code", "000000")])));
    assert_eq!(problem.field.as_deref(), Some("code"));
    form(signing.answer(Answer::Back));
    form(signing.answer(first()));
    let mut account = done(signing.answer(answer(&[("code", "123 456")])));
    account.lock();
    account.unlock().ok().unwrap();
    let Ok(Step::Form(asked)) = account.answer(answer(&[("password", PASSWORD)])) else {
        panic!("it doesn't ask for a code");
    };
    assert_eq!(asked.fields[0].id, "code");
    let opened = account.answer(answer(&[("code", "123456")]));
    assert!(matches!(opened, Ok(Step::Done(()))));
}

#[test]
fn the_real_program_asks_the_same() {
    let Some(program) = std::env::var_os("NEED_OP") else {
        return;
    };
    let folder = folder();
    let service = OnePassword {
        program: Some(program.into()),
        env: ["HTTPS_PROXY", "https_proxy"]
            .map(|name| (name.to_owned(), "http://127.0.0.1:1".to_owned()))
            .into(),
    };
    let mut signing = service.sign_in(Box::new(Kept::new(folder.path())));
    let typed = |address: &str| {
        answer(&[
            ("address", address),
            ("email", "sam@example.org"),
            ("key", "A3-AAAAAA-AAAAAA-AAAAA-AAAAA-AAAAA-AAAAA"),
            ("password", PASSWORD),
        ])
    };
    let problem = refused(signing.answer(typed("passwords-test.invalid")));
    assert_eq!(problem.field.as_deref(), Some("address"), "{problem}");
    // Both questions came in this order, or it would end with what `op` said instead.
    let problem = refused(signing.answer(typed("passwords-test.1password.com")));
    assert!(problem.says.contains("can’t be reached"), "{problem}");
}
