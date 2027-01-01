//! What an account keeps, in a real keyring. Needs a session with a Secret Service, so it runs when
//! `NEED_KEYRING` is set.

use tuna_accounts::Keep;
use tuna_accounts::keep::InKeyring;

#[test]
fn what_is_kept_comes_back_and_goes_with_the_account() {
    if std::env::var_os("NEED_KEYRING").is_none() {
        eprintln!("passed over: NEED_KEYRING isn't set");
        return;
    }
    let dir = std::env::temp_dir().join(format!("tuna-accounts-{}", std::process::id()));
    let one = InKeyring::new("one", &dir);
    let two = InKeyring::new("two", &dir);
    one.put("session", b"first").unwrap();
    one.put("session", b"\0second").unwrap();
    two.put("session", b"other").unwrap();
    let again = InKeyring::new("one", &dir);
    assert_eq!(
        again.get("session").unwrap().unwrap().as_slice(),
        b"\0second"
    );
    assert!(again.get("else").unwrap().is_none());
    assert!(again.folder().unwrap().is_dir());
    again.clear().unwrap();
    assert!(one.get("session").unwrap().is_none() && !dir.join("one").exists());
    assert_eq!(two.get("session").unwrap().unwrap().as_slice(), b"other");
    two.clear().unwrap();
    let _ = std::fs::remove_dir(&dir);
}
