//! Accounts of password services: signing in, unlocking, and getting what is in them.
//!
//! An account works on threads of its own, one call at a time. What comes back after it was locked
//! or given up is dropped.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use adw::Event;
use tuna_accounts::keep::InKeyring;
use tuna_accounts::{
    Account, Answer, Detail, Form, Keep, Kind, Login, Problem, Secret, Service, SignIn, State,
    Step, What, Why, Zeroizing,
};

use crate::app::{Ask, Over, PAGE, Passwords};
use crate::store::SavedAccount;

type Keeps = Box<dyn Fn(&str) -> Box<dyn Keep>>;
type Signing = Arc<Mutex<Box<dyn SignIn>>>;
type Stepped = Result<Step<Option<Box<dyn Account>>>, Problem>;

/// How long an open account goes without asking its service for changes.
const SYNC: Duration = Duration::from_secs(15 * 60);

pub struct Accounts {
    pub services: Vec<Arc<dyn Service>>,
    keeps: Keeps,
    pub held: Vec<Held>,
    pub flow: Option<Flow>,
    pub seen: Option<Seen>,
    /// Counts what was begun, so that an answer to something given up is known as one.
    turns: Arc<AtomicU64>,
}

/// An account that was added.
pub struct Held {
    pub saved: SavedAccount,
    pub service_name: &'static str,
    pub state: State,
    pub logins: Vec<Login>,
    /// It is getting changes.
    pub busy: bool,
    /// Why the last sync didn't work.
    pub problem: Option<String>,
    account: Option<Arc<Mutex<Box<dyn Account>>>>,
    turn: u64,
    synced: Instant,
}

impl Held {
    pub fn is_open(&self) -> bool {
        self.state == State::Open
    }

    /// The logins with these words, in a folder.
    pub fn list(&self, folder: Option<&str>, words: &str) -> Vec<&Login> {
        let words = words.to_lowercase();
        let words: Vec<_> = words.split_whitespace().collect();
        let mut found: Vec<_> = (self.logins.iter())
            .filter(|l| folder.is_none() || l.folder.as_deref() == folder)
            .filter(|l| {
                let text = format!("{}\n{}\n{}", l.title, l.username, l.sites.join("\n"));
                let text = text.to_lowercase();
                words.iter().all(|word| text.contains(word))
            })
            .collect();
        found.sort_by_cached_key(|l| l.title.to_lowercase());
        found
    }

    pub fn folders(&self) -> Vec<String> {
        let mut all: Vec<_> = self
            .logins
            .iter()
            .filter_map(|l| l.folder.clone())
            .collect();
        all.sort_by_cached_key(|name| name.to_lowercase());
        all.dedup();
        all
    }
}

/// Signing in, or unlocking an account.
pub struct Flow {
    /// The place of the service in the list.
    pub service: usize,
    /// The account to unlock. None signs in to a new one.
    pub unlocks: Option<String>,
    /// What the new account is going to be called.
    new: String,
    signing: Option<Signing>,
    pub shown: Shown,
    pub typed: HashMap<String, Zeroizing<String>>,
    pub busy: bool,
    pub problem: Option<Problem>,
    turn: u64,
}

pub enum Shown {
    Starting,
    Form(Form),
    Browser { address: String, says: String },
    Wait { says: String, code: Option<String> },
}

/// The login that is shown.
pub struct Seen {
    pub account: String,
    pub id: String,
    pub details: Option<Result<Vec<Detail>, Problem>>,
    /// The secrets that are shown in full, and until when a code works.
    pub shown: HashMap<String, (Secret, Option<Instant>)>,
}

/// What a secret was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Use {
    Show,
    /// A shown code ran out.
    Renew,
    Copy(String),
}

/// A login that wants the master password again.
pub struct Again {
    pub account: String,
    pub id: String,
    pub what: What,
    pub then: Use,
    pub password: Zeroizing<String>,
    pub problem: Option<String>,
}

pub fn key_of(what: &What) -> String {
    match what {
        What::Password => "password".into(),
        What::Code => "code".into(),
        What::Field(id) => format!("field-{id}"),
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Accounts {
    pub fn new(saved: &[SavedAccount]) -> Self {
        let data = gio::glib::user_data_dir().join("tuna-passwords/accounts");
        let keeps: Keeps = Box::new(move |id| Box::new(InKeyring::new(id, &data)));
        Self::with(tuna_accounts::services(), keeps, saved)
    }

    pub fn with(services: Vec<Arc<dyn Service>>, keeps: Keeps, saved: &[SavedAccount]) -> Self {
        let held = saved.iter().filter_map(|saved| {
            let service = services.iter().find(|s| s.id() == saved.service)?;
            Some(Held {
                saved: saved.clone(),
                service_name: service.name(),
                state: State::Locked,
                logins: Vec::new(),
                busy: false,
                problem: None,
                account: None,
                turn: 0,
                synced: Instant::now(),
            })
        });
        let held = held.collect();
        Self {
            services,
            keeps,
            held,
            flow: None,
            seen: None,
            turns: Arc::default(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&Held> {
        self.held.iter().find(|h| h.saved.id == id)
    }

    fn get_mut(&mut self, id: &str) -> Option<&mut Held> {
        self.held.iter_mut().find(|h| h.saved.id == id)
    }

    pub fn open(&self) -> impl Iterator<Item = &Held> {
        self.held.iter().filter(|h| h.is_open())
    }

    fn turn(&self) -> u64 {
        self.turns.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// When something here needs the app next.
    pub(crate) fn next(&self) -> Option<Instant> {
        let sync = self.open().filter(|h| !h.busy).map(|h| h.synced + SYNC);
        let codes = self.seen.iter().flat_map(|s| s.shown.values());
        // The seconds that are left are shown.
        let codes = codes
            .filter(|(_, until)| until.is_some())
            .map(|_| Instant::now() + Duration::from_secs(1));
        sync.chain(codes).min()
    }
}

impl Passwords {
    /// Calls an account away from the window, and hears how it is afterwards.
    fn with_account<T: Send + 'static>(
        &mut self,
        id: &str,
        ev: &mut Event<'_>,
        work: impl FnOnce(&mut dyn Account) -> T + Send + 'static,
        then: impl FnOnce(&mut Self, T, &mut Event<'_>) + Send + 'static,
    ) {
        let Some(held) = self.accounts.get(id) else {
            return;
        };
        let Some(account) = held.account.clone() else {
            return;
        };
        let (turn, id) = (held.turn, id.to_owned());
        self.background(
            ev,
            move || {
                let mut account = lock(&account);
                let done = work(&mut **account);
                (done, account.state(), account.logins())
            },
            move |app, (done, state, logins), ev| {
                let held = app.accounts.get_mut(&id).filter(|h| h.turn == turn);
                let Some(held) = held else {
                    return;
                };
                held.state = state;
                held.logins = logins;
                then(app, done, ev);
                app.schedule();
            },
        );
    }

    /// Gets the accounts of before ready to be unlocked.
    pub(crate) fn resume_accounts(&mut self, ev: &mut Event<'_>) {
        let ids: Vec<_> = self
            .accounts
            .held
            .iter()
            .filter(|h| h.account.is_none())
            .map(|h| h.saved.id.clone())
            .collect();
        // Someone who only has an account is asked for it at once.
        let only = (self.unlock.path.is_none() && ids.len() == 1).then(|| ids[0].clone());
        for id in ids {
            self.resume(&id, only.as_ref() == Some(&id), ev);
        }
    }

    fn resume(&mut self, id: &str, then_unlock: bool, ev: &mut Event<'_>) {
        let Some(held) = self.accounts.get(id) else {
            return;
        };
        let kind = held.saved.service.clone();
        let Some(service) = self.accounts.services.iter().find(|s| s.id() == kind) else {
            return;
        };
        let service = service.clone();
        let keep = (self.accounts.keeps)(id);
        let id = id.to_owned();
        self.background(
            ev,
            move || service.resume(keep),
            move |app, resumed, ev| {
                let Some(held) = app.accounts.get_mut(&id) else {
                    return;
                };
                match resumed {
                    Ok(account) => {
                        held.state = account.state();
                        held.problem = None;
                        held.account = Some(Arc::new(Mutex::new(account)));
                        if then_unlock {
                            app.unlock_account(&id, ev);
                        }
                    }
                    Err(problem) => {
                        if problem.why == Why::SignedOut {
                            held.state = State::SignedOut;
                        }
                        held.problem = Some(problem.says);
                    }
                }
            },
        );
    }

    // Signing in and unlocking.

    /// Asks which service to add, unless there is only one.
    pub fn add_account(&mut self, ev: &mut Event<'_>) {
        match self.accounts.services.len() {
            0 => {}
            1 => self.sign_in(0, ev),
            _ => self.over = Some(Over::Services),
        }
    }

    pub fn sign_in(&mut self, service: usize, ev: &mut Event<'_>) {
        let Some(kind) = self.accounts.services.get(service) else {
            return;
        };
        let new = gio::glib::uuid_string_random().to_string();
        let signing = kind.sign_in((self.accounts.keeps)(&new));
        let signing = Some(Arc::new(Mutex::new(signing)));
        self.begin_flow(service, None, new, signing, ev);
    }

    /// Asks for what opens an account, or to sign in again where the session is over.
    pub fn unlock_account(&mut self, id: &str, ev: &mut Event<'_>) {
        let Some(held) = self.accounts.get(id) else {
            return;
        };
        let kind = held.saved.service.clone();
        let (state, ready) = (held.state, held.account.is_some());
        let Some(service) = self.accounts.services.iter().position(|s| s.id() == kind) else {
            return;
        };
        match state {
            State::Open => self.at = Some(id.to_owned()),
            State::SignedOut => self.sign_in(service, ev),
            // The keyring didn't give it before.
            State::Locked if !ready => self.resume(id, true, ev),
            State::Locked => {
                self.begin_flow(service, Some(id.to_owned()), String::new(), None, ev);
            }
        }
    }

    fn begin_flow(
        &mut self,
        service: usize,
        unlocks: Option<String>,
        new: String,
        signing: Option<Signing>,
        ev: &mut Event<'_>,
    ) {
        self.accounts.flow = Some(Flow {
            service,
            unlocks,
            new,
            signing,
            shown: Shown::Starting,
            typed: HashMap::new(),
            busy: false,
            problem: None,
            turn: 0,
        });
        self.over = Some(Over::Flow);
        self.step(None, ev);
    }

    /// Goes on with what was typed.
    pub fn answer_form(&mut self, ev: &mut Event<'_>) {
        let Some(flow) = self.accounts.flow.as_ref().filter(|f| !f.busy) else {
            return;
        };
        let Shown::Form(form) = &flow.shown else {
            return;
        };
        let value = |id: &str| flow.typed.get(id).cloned().unwrap_or_default();
        let missing = form.fields.iter().find(|field| {
            !field.optional && field.kind != Kind::Switch && value(&field.id).trim().is_empty()
        });
        if let Some(field) = missing {
            return ev.focus_field(&format!("flow-{}", field.id));
        }
        let fields = form.fields.iter().map(|f| (f.id.clone(), value(&f.id)));
        let answer = Answer::Form(fields.collect());
        self.step(Some(answer), ev);
    }

    pub fn answer_flow(&mut self, answer: Answer, ev: &mut Event<'_>) {
        self.step(Some(answer), ev);
    }

    /// Tries the start again, after that failed.
    pub fn start_flow_again(&mut self, ev: &mut Event<'_>) {
        self.step(None, ev);
    }

    fn step(&mut self, answer: Option<Answer>, ev: &mut Event<'_>) {
        let turn = self.accounts.turn();
        let turns = self.accounts.turns.clone();
        let waits = matches!(answer, Some(Answer::Waited)) && self.has_window();
        let Some(flow) = &mut self.accounts.flow else {
            return;
        };
        flow.turn = turn;
        flow.busy = !matches!(answer, Some(Answer::Waited));
        if flow.busy {
            flow.problem = None;
        }
        // Another turn began when this one's comes: what it would ask for isn't wanted any more.
        let wanted = move || turns.load(Ordering::SeqCst) == turn;
        let pause = move || {
            if waits {
                std::thread::sleep(Duration::from_secs(1));
            }
        };
        if let Some(signing) = flow.signing.clone() {
            self.background(
                ev,
                move || {
                    pause();
                    let mut signing = lock(&signing);
                    wanted().then(|| match answer {
                        None => signing.start(),
                        Some(answer) => signing.answer(answer),
                    })
                },
                move |app, done, ev| {
                    let done = done.map(|done| done.map(|step| map(step, Some)));
                    app.stepped(turn, done, ev);
                },
            );
        } else if let Some(id) = flow.unlocks.clone() {
            self.with_account(
                &id,
                ev,
                move |account| {
                    pause();
                    wanted().then(|| match answer {
                        None => account.unlock(),
                        Some(answer) => account.answer(answer),
                    })
                },
                move |app, done, ev| {
                    let done = done.map(|done| done.map(|step| map(step, |()| None)));
                    app.stepped(turn, done, ev);
                },
            );
        }
    }

    fn stepped(&mut self, turn: u64, done: Option<Stepped>, ev: &mut Event<'_>) {
        let flow = self.accounts.flow.as_mut().filter(|f| f.turn == turn);
        let (Some(flow), Some(done)) = (flow, done) else {
            return;
        };
        flow.busy = false;
        let step = match done {
            Ok(step) => step,
            Err(problem) => {
                if problem.why == Why::SignedOut && flow.unlocks.is_some() {
                    let id = flow.unlocks.clone().unwrap_or_default();
                    self.end_flow(ev);
                    if let Some(held) = self.accounts.get_mut(&id) {
                        held.state = State::SignedOut;
                    }
                    return ev.toast(problem.says);
                }
                // What was wrong is typed again. What was right stays.
                let secret = match &flow.shown {
                    Shown::Form(form) => form.fields.iter().find(|f| {
                        let about = problem.field.as_ref().is_none_or(|id| *id == f.id);
                        about && matches!(f.kind, Kind::Secret | Kind::Code)
                    }),
                    _ => None,
                };
                if let Some(field) = secret.filter(|_| problem.why == Why::Wrong) {
                    flow.typed.remove(&field.id);
                    ev.forget_typed(&format!("flow-{}", field.id));
                }
                if let Some(id) = &problem.field {
                    ev.focus_field(&format!("flow-{id}"));
                }
                flow.problem = Some(problem);
                return;
            }
        };
        match step {
            Step::Form(form) => {
                forget(flow, ev);
                let typed = form.fields.iter().filter(|f| !f.value.is_empty());
                flow.typed = typed
                    .map(|f| (f.id.clone(), Zeroizing::new(f.value.clone())))
                    .collect();
                let first = form.fields.iter().find(|f| {
                    let typed = matches!(f.kind, Kind::Text | Kind::Secret | Kind::Code);
                    typed && f.value.is_empty()
                });
                if let Some(field) = first {
                    ev.focus_field(&format!("flow-{}", field.id));
                }
                flow.shown = Shown::Form(form);
            }
            Step::Browser { address, says } => {
                let known =
                    matches!(&flow.shown, Shown::Browser { address: at, .. } if *at == address);
                if !known && ev.tx.open_url(&address).is_err() {
                    let problem = Problem::new(Why::Other, "The browser couldn’t be opened");
                    flow.problem = Some(problem);
                }
                flow.shown = Shown::Browser { address, says };
                self.step(Some(Answer::Waited), ev);
            }
            Step::Wait { says, code } => {
                flow.shown = Shown::Wait { says, code };
                self.step(Some(Answer::Waited), ev);
            }
            Step::Done(account) => {
                let id = match (account, flow.unlocks.clone()) {
                    (Some(account), _) => self.added(account),
                    (None, Some(id)) => id,
                    (None, None) => return,
                };
                self.end_flow(ev);
                self.show_account(&id, None, ev);
                self.used_now();
                self.sync_account(&id, ev);
            }
        }
    }

    /// Takes in an account that was just signed in to.
    fn added(&mut self, account: Box<dyn Account>) -> String {
        let Some(flow) = &mut self.accounts.flow else {
            return String::new();
        };
        // It is used now, so giving up doesn't clear it any more.
        let id = std::mem::take(&mut flow.new);
        let service = &self.accounts.services[flow.service];
        let saved = SavedAccount {
            id: id.clone(),
            service: service.id().to_owned(),
            name: account.name(),
        };
        let held = Held {
            service_name: service.name(),
            state: account.state(),
            logins: account.logins(),
            busy: false,
            problem: None,
            account: Some(Arc::new(Mutex::new(account))),
            turn: 0,
            synced: Instant::now(),
            saved: saved.clone(),
        };
        // Signing in again takes the place of what was there.
        let same = |h: &SavedAccount| h.service == saved.service && h.name == saved.name;
        let old = self.accounts.held.iter().position(|h| same(&h.saved));
        match old {
            Some(at) => {
                let old = std::mem::replace(&mut self.accounts.held[at], held);
                let keep = (self.accounts.keeps)(&old.saved.id);
                std::thread::spawn(move || {
                    drop(old);
                    let _ = keep.clear();
                });
            }
            None => self.accounts.held.push(held),
        }
        self.remember_accounts();
        id
    }

    fn remember_accounts(&mut self) {
        self.store.accounts = self.accounts.held.iter().map(|h| h.saved.clone()).collect();
        self.store.save();
    }

    /// Gives up signing in or unlocking, or puts its window away when that is done.
    pub fn end_flow(&mut self, ev: &mut Event<'_>) {
        self.accounts.turn();
        if matches!(self.over, Some(Over::Flow)) {
            self.over = None;
        }
        let Some(mut flow) = self.accounts.flow.take() else {
            return;
        };
        forget(&mut flow, ev);
        if let Some(signing) = flow.signing.filter(|_| !flow.new.is_empty()) {
            let keep = (self.accounts.keeps)(&flow.new);
            self.background(
                ev,
                move || {
                    // After what it may still be doing.
                    drop(lock(&signing));
                    drop(signing);
                    let _ = keep.clear();
                },
                |_, (), _| {},
            );
        }
    }

    // Using an account.

    pub fn show_account(&mut self, id: &str, folder: Option<String>, ev: &mut Event<'_>) {
        self.at = Some(id.to_owned());
        self.folder = folder;
        self.accounts.seen = None;
        self.search.clear();
        self.shown = PAGE;
        ev.show_content(true);
        ev.focus_field("search");
    }

    pub fn sync_account(&mut self, id: &str, ev: &mut Event<'_>) {
        let Some(held) = self.accounts.get_mut(id).filter(|h| h.is_open() && !h.busy) else {
            return;
        };
        held.busy = true;
        held.synced = Instant::now();
        let at = id.to_owned();
        self.with_account(
            id,
            ev,
            |account| account.sync(),
            move |app, done, _| {
                if let Some(held) = app.accounts.get_mut(&at) {
                    held.busy = false;
                    held.problem = done.err().map(|problem| problem.says);
                }
            },
        );
    }

    pub fn see(&mut self, account: &str, id: &str, ev: &mut Event<'_>) {
        self.at = Some(account.to_owned());
        self.accounts.seen = Some(Seen {
            account: account.to_owned(),
            id: id.to_owned(),
            details: None,
            shown: HashMap::new(),
        });
        let login = id.to_owned();
        let of = login.clone();
        self.with_account(
            account,
            ev,
            move |account| account.details(&login),
            move |app, details, _| {
                if let Some(seen) = app.accounts.seen.as_mut().filter(|s| s.id == of) {
                    seen.details = Some(details);
                }
            },
        );
    }

    /// Gets a secret, to show or to copy it.
    pub fn fetch(
        &mut self,
        account: &str,
        id: &str,
        what: What,
        then: Use,
        password: Option<Zeroizing<String>>,
        ev: &mut Event<'_>,
    ) {
        let (of, login) = (account.to_owned(), id.to_owned());
        let asked = (login.clone(), what.clone());
        let again = password.is_some();
        self.with_account(
            account,
            ev,
            move |account| {
                let password = password.as_ref().map(|p| p.as_str());
                account.secret(&asked.0, &asked.1, password)
            },
            move |app, secret, ev| app.fetched(Asked(of, login, what, then), again, secret, ev),
        );
    }

    fn fetched(
        &mut self,
        Asked(account, id, what, then): Asked,
        again: bool,
        secret: Result<Secret, Problem>,
        ev: &mut Event<'_>,
    ) {
        let seen = self.accounts.seen.as_mut();
        let seen = seen.filter(|s| s.account == account && s.id == id);
        match (secret, &then) {
            (Ok(secret), Use::Copy(label)) => {
                self.close_again(ev);
                self.copy(secret.text.to_string(), label, ev);
            }
            (Ok(secret), _) => {
                let until = secret.left.map(|s| Instant::now() + Duration::from_secs(s));
                if let Some(seen) = seen {
                    // A code that someone hid meanwhile stays hidden.
                    if then == Use::Show || seen.shown.contains_key(&key_of(&what)) {
                        seen.shown.insert(key_of(&what), (secret, until));
                    }
                }
                self.close_again(ev);
            }
            (Err(_), Use::Renew) => {
                if let Some(seen) = seen {
                    seen.shown.remove(&key_of(&what));
                }
            }
            (Err(problem), _) if problem.why == Why::AskAgain => {
                ev.forget_typed("again");
                ev.focus_field("again");
                self.over = Some(Over::Again(Again {
                    account,
                    id,
                    what,
                    then,
                    password: Zeroizing::default(),
                    problem: again.then_some(problem.says),
                }));
            }
            (Err(problem), _) => ev.toast(problem.says),
        }
    }

    pub fn close_again(&mut self, ev: &mut Event<'_>) {
        if matches!(self.over, Some(Over::Again(_))) {
            ev.forget_typed("again");
            self.over = None;
        }
    }

    pub fn answer_again(&mut self, ev: &mut Event<'_>) {
        if let Some(Over::Again(again)) = &mut self.over {
            let password = std::mem::take(&mut again.password);
            let (account, id) = (again.account.clone(), again.id.clone());
            let (what, then) = (again.what.clone(), again.then.clone());
            self.fetch(&account, &id, what, then, Some(password), ev);
        }
    }

    /// Locks every account.
    pub(crate) fn lock_accounts(&mut self, ev: &mut Event<'_>) {
        if self.accounts.flow.is_some() {
            self.end_flow(ev);
        }
        self.close_again(ev);
        self.accounts.seen = None;
        self.at = None;
        self.folder = None;
        for n in 0..self.accounts.held.len() {
            let turn = self.accounts.turn();
            let held = &mut self.accounts.held[n];
            held.logins.clear();
            held.busy = false;
            held.turn = turn;
            if held.state != State::Open {
                continue;
            }
            held.state = State::Locked;
            let id = held.saved.id.clone();
            self.with_account(&id, ev, |account| account.lock(), |_, (), _| {});
        }
    }

    pub(crate) fn sign_out(&mut self, id: &str, ev: &mut Event<'_>) {
        let Some(at) = self.accounts.held.iter().position(|h| h.saved.id == id) else {
            return;
        };
        let held = self.accounts.held.remove(at);
        self.remember_accounts();
        if self.at.as_deref() == Some(id) {
            self.at = None;
            self.accounts.seen = None;
        }
        let keep = (self.accounts.keeps)(id);
        self.background(
            ev,
            move || {
                if let Some(account) = &held.account {
                    lock(account).sign_out();
                }
                keep.clear()
            },
            |_, cleared, ev| match cleared {
                Ok(()) => ev.toast("The account was removed from this computer"),
                Err(problem) => ev.toast(problem.says),
            },
        );
    }

    pub fn ask_sign_out(&mut self, id: &str) {
        self.ask = Some(Ask::SignOut(id.to_owned()));
    }

    /// Does what is due: new codes, and changes from the services.
    pub(crate) fn tick_accounts(&mut self, ev: &mut Event<'_>) {
        let now = Instant::now();
        if let Some(seen) = &self.accounts.seen {
            let over = |(_, until): &(Secret, Option<Instant>)| until.is_some_and(|at| at <= now);
            if seen.shown.get("code").is_some_and(over) {
                let (account, id) = (seen.account.clone(), seen.id.clone());
                self.fetch(&account, &id, What::Code, Use::Renew, None, ev);
            }
        }
        let due = self.accounts.open().filter(|h| h.synced + SYNC <= now);
        let due: Vec<_> = due.map(|h| h.saved.id.clone()).collect();
        for id in due {
            self.sync_account(&id, ev);
        }
    }
}

/// The account, the login, what of it and what for.
struct Asked(String, String, What, Use);

fn map<T, U>(step: Step<T>, f: impl FnOnce(T) -> U) -> Step<U> {
    match step {
        Step::Form(form) => Step::Form(form),
        Step::Browser { address, says } => Step::Browser { address, says },
        Step::Wait { says, code } => Step::Wait { says, code },
        Step::Done(done) => Step::Done(f(done)),
    }
}

/// Forgets what was typed in the form that is shown.
fn forget(flow: &mut Flow, ev: &mut Event<'_>) {
    flow.typed.clear();
    if let Shown::Form(form) = &flow.shown {
        for field in &form.fields {
            ev.forget_typed(&format!("flow-{}", field.id));
        }
    }
}
