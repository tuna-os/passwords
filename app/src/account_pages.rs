//! What accounts of password services look like.

use std::time::Instant;

use adw::Event;
use adw::prelude::*;
use tuna_accounts::{Answer, Detail, Field, Kind, Login, State, Value, What, Zeroizing};
use tuna_vault::vault::web_address;

use crate::accounts::{Again, Flow, Held, Seen, Shown, Use, key_of};
use crate::app::{After, Over, PAGE, Passwords};
use crate::pages::{DOTS, named, search_bar};

type A = Passwords;

const ICON: &str = "avatar-default-symbolic";

// The sidebar and the page for when everything is locked.

/// The id of an account, or of a folder in it, in the sidebar.
fn nav(account: &str, folder: Option<&str>) -> String {
    match folder {
        None => format!("account-{account}"),
        Some(folder) => format!("account-{account}/{folder}"),
    }
}

pub fn selected(app: &A) -> Option<String> {
    Some(nav(app.at.as_ref()?, app.folder.as_deref()))
}

pub fn sidebar_items(held: &Held) -> Vec<SidebarItem> {
    let id = &held.saved.id;
    let first = SidebarItem::new(nav(id, None), held.saved.name.clone());
    let first = first.icon(ICON).subtitle(match held.state {
        State::Open => held.service_name.to_owned(),
        State::Locked => format!("{} · Locked", held.service_name),
        State::SignedOut => format!("{} · Signed Out", held.service_name),
    });
    let folders = held.folders().into_iter().map(|name| {
        SidebarItem::new(nav(id, Some(&name)), name)
            .icon("folder-symbolic")
            .level(1)
    });
    std::iter::once(first).chain(folders).collect()
}

/// Where something in the sidebar leads, if it is of an account.
pub fn place_of(item: &str) -> Option<After> {
    let rest = item.strip_prefix("account-")?;
    let (id, folder) = match rest.split_once('/') {
        Some((id, folder)) => (id, Some(folder.to_owned())),
        None => (rest, None),
    };
    Some(After::Account(id.to_owned(), folder))
}

/// The accounts, for the page that is shown while all is locked.
pub fn start_group(app: &A) -> Option<PreferencesGroup<A>> {
    let accounts = &app.accounts;
    if accounts.held.is_empty() && accounts.services.is_empty() {
        return None;
    }
    let mut group = PreferencesGroup::new().title("Accounts");
    for held in &accounts.held {
        let id = held.saved.id.clone();
        let says = match (&held.problem, held.state) {
            (Some(problem), _) => problem.clone(),
            (None, State::SignedOut) => format!("{} · Signed Out", held.service_name),
            _ => held.service_name.to_owned(),
        };
        group = group.row(
            NavigationRow::new(format!("account-{id}"), held.saved.name.clone())
                .subtitle(says)
                .on_activated(move |a: &mut A, ev| a.unlock_account(&id, ev)),
        );
    }
    if !accounts.services.is_empty() {
        group = group.row(
            ButtonRow::new("add-account", "Add Account…")
                .on_activated(|a: &mut A, ev| a.add_account(ev)),
        );
    }
    Some(group)
}

// An account.

pub fn page(app: &A, held: &Held) -> Page<A> {
    let id = held.saved.id.clone();
    if !held.is_open() {
        let (title, says, button) = if held.state == State::SignedOut {
            ("Signed Out", "Sign in again to see your logins", "Sign In…")
        } else {
            (
                "Locked",
                "Your logins are on this computer, encrypted",
                "Unlock…",
            )
        };
        let status = StatusPage::new("system-lock-screen-symbolic", title)
            .description(says)
            .button(
                Button::new("unlock-account", button)
                    .style(ButtonStyle::Suggested)
                    .pill()
                    .on_press({
                        let id = id.clone();
                        move |a: &mut A, ev| a.unlock_account(&id, ev)
                    }),
            );
        return Page::status(held.saved.name.clone(), status).header_end(menu(&id));
    }
    if let Some(seen) = app.accounts.seen.as_ref().filter(|s| s.account == id)
        && let Some(login) = held.logins.iter().find(|l| l.id == seen.id)
    {
        return login_page(held, seen, login);
    }
    list(app, held)
}

fn menu(id: &str) -> MenuButton<A> {
    let (sync, out) = (id.to_owned(), id.to_owned());
    let menu = Menu::new()
        .item("Sync Now", move |a: &mut A, ev| {
            ev.close_popover();
            a.sync_account(&sync, ev);
        })
        .item("Sign Out…", move |a: &mut A, ev| {
            ev.close_popover();
            a.ask_sign_out(&out);
        });
    MenuButton::icon("account-menu", "view-more-symbolic", "Account", menu)
}

fn list(app: &A, held: &Held) -> Page<A> {
    let found = held.list(app.folder.as_deref(), &app.search);
    let title = app.folder.clone().unwrap_or(held.saved.name.clone());
    let others = crate::pages::elsewhere(app);
    let mut page = if found.is_empty() && others.is_empty() {
        let status = if app.search.is_empty() {
            StatusPage::new("dialog-password-symbolic", "No Logins Yet").description(format!(
                "Logins you add in {} show up here",
                held.service_name
            ))
        } else {
            StatusPage::new("edit-find-symbolic", "No Results Found")
                .description("Passwords and hidden fields aren’t searched")
        };
        Page::status(title, status)
    } else {
        let more = found.len().saturating_sub(app.shown);
        let rows = found.into_iter().take(app.shown);
        let mut group = PreferencesGroup::new().rows(rows.map(|login| row(&held.saved.id, login)));
        if more > 0 {
            group = group.row(
                ButtonRow::new("more", format!("Show More ({more})"))
                    .on_activated(|a: &mut A, _| a.shown += PAGE),
            );
        }
        others
            .into_iter()
            .fold(Page::new(title).group(group), Page::group)
    };
    page = page
        .top_bar(search_bar(app))
        .header_end(menu(&held.saved.id));
    if held.busy {
        page = page.subtitle("Syncing…");
    }
    match &held.problem {
        Some(problem) => page.banner(problem.clone(), None),
        None => page,
    }
}

pub fn row(account: &str, login: &Login) -> ActionRow<A> {
    let title = named(&login.title);
    let id = &login.id;
    let of = (account.to_owned(), id.clone());
    let mut row = ActionRow::new(format!("login-{account}-{id}"), title.clone())
        .prefix(Avatar::new(32.0, title))
        .on_activated(move |a: &mut A, ev| {
            a.leave(After::Login(of.0.clone(), of.1.clone()), ev);
        });
    if !login.username.is_empty() {
        let name = login.username.clone();
        row = row.subtitle(name.clone()).button(
            Button::icon(format!("login-user-{id}"), ICON, "Copy Username")
                .style(ButtonStyle::Flat)
                .on_press(move |a: &mut A, ev| a.copy(name.clone(), "Username", ev)),
        );
    }
    if login.has_password {
        let key = format!("login-pass-{id}");
        let button = Button::icon(key, "dialog-password-symbolic", "Copy Password");
        row = row.button(copies(button, account, id, What::Password, "Password"));
    }
    row
}

/// A button that gets a secret and copies it.
fn copies(button: Button<A>, account: &str, id: &str, what: What, label: &str) -> Button<A> {
    let (account, id, label) = (account.to_owned(), id.to_owned(), label.to_owned());
    button
        .style(ButtonStyle::Flat)
        .on_press(move |a: &mut A, ev| {
            a.fetch(
                &account,
                &id,
                what.clone(),
                Use::Copy(label.clone()),
                None,
                ev,
            );
        })
}

fn login_page(held: &Held, seen: &Seen, login: &Login) -> Page<A> {
    let title = named(&login.title);
    let page = Page::new(title)
        .back(|a: &mut A, _| a.accounts.seen = None)
        .subtitle(held.saved.name.clone());
    let details = match &seen.details {
        None => {
            let waits = hbox(12.0).centered().child(Spinner::new(24.0));
            return page.group(PreferencesGroup::new().widget(waits));
        }
        Some(Err(problem)) => {
            let row = ActionRow::new("login-error", problem.says.clone()).error(true);
            return page.group(PreferencesGroup::new().row(row));
        }
        Some(Ok(details)) => details,
    };
    let mut group = PreferencesGroup::new();
    let mut notes = Vec::new();
    for (n, detail) in details.iter().enumerate() {
        if let Value::Notes(text) = &detail.value {
            notes.push(crate::pages::note(&detail.label, text));
        } else {
            group = group.row(line(seen, n, detail));
        }
    }
    let mut about = PreferencesGroup::new().title("About This Login");
    if let Some(folder) = &login.folder {
        about = about.row(ActionRow::new("login-folder", "Folder").value(folder.clone()));
    }
    about = about.row(
        ActionRow::new("login-where", "Kept In")
            .subtitle(format!("Change it in {}", held.service_name))
            .value(held.service_name),
    );
    notes
        .into_iter()
        .fold(page.group(group), Page::group)
        .group(about)
}

fn line(seen: &Seen, n: usize, detail: &Detail) -> ActionRow<A> {
    let label = &detail.label;
    let row = ActionRow::new(format!("detail-{n}"), label.clone()).property();
    let plain = |row: ActionRow<A>, text: &str| {
        let (text, what) = (text.to_owned(), label.clone());
        row.subtitle(text.clone()).button(
            Button::icon(
                format!("copy-detail-{n}"),
                "edit-copy-symbolic",
                format!("Copy {label}"),
            )
            .style(ButtonStyle::Flat)
            .on_press(move |a: &mut A, ev| a.copy(text.clone(), &what, ev)),
        )
    };
    let what = match &detail.value {
        Value::Text(text) | Value::Notes(text) => return plain(row, text),
        Value::Site(site) => {
            let row = plain(row, site);
            return match web_address(site) {
                Some(address) => {
                    row.button(crate::pages::open_site(format!("open-detail-{n}"), address))
                }
                None => row,
            };
        }
        Value::Secret(what) => what,
    };
    let key = key_of(what);
    let shown = seen.shown.get(&key);
    let mut row = match shown {
        None => row.subtitle(DOTS),
        Some((secret, until)) => {
            let text = secret.text.as_str();
            let text = match what {
                What::Code if text.is_ascii() => {
                    let (a, b) = text.split_at(text.len().div_ceil(2));
                    format!("{a} {b}")
                }
                _ => text.to_owned(),
            };
            let row = row.subtitle(text);
            match until {
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now()).as_secs();
                    row.value(format!("{} s", left.max(1)))
                }
                None => row,
            }
        }
    };
    let (icon, verb) = match shown {
        Some(_) => ("view-conceal-symbolic", "Hide"),
        None => ("view-reveal-symbolic", "Show"),
    };
    let of = (seen.account.clone(), seen.id.clone(), what.clone());
    let hides = shown.is_some().then(|| key.clone());
    row = row.button(
        Button::icon(format!("show-{key}"), icon, format!("{verb} {label}"))
            .style(ButtonStyle::Flat)
            .on_press(move |a: &mut A, ev| match (&hides, &mut a.accounts.seen) {
                (Some(key), Some(seen)) => {
                    seen.shown.remove(key);
                }
                _ => a.fetch(&of.0, &of.1, of.2.clone(), Use::Show, None, ev),
            }),
    );
    let button = Button::icon(
        format!("copy-{key}"),
        "edit-copy-symbolic",
        format!("Copy {label}"),
    );
    row.button(copies(button, &seen.account, &seen.id, what.clone(), label))
}

// Windows over the others.

pub fn services(app: &A) -> Dialog<A> {
    let rows = app
        .accounts
        .services
        .iter()
        .enumerate()
        .map(|(n, service)| {
            NavigationRow::new(format!("service-{}", service.id()), service.name())
                .on_activated(move |a: &mut A, ev| a.sign_in(n, ev))
        });
    let group = PreferencesGroup::new()
        .description("Their logins show up here next to your databases.")
        .rows(rows.collect::<Vec<_>>());
    Dialog::preferences("Add Account", [group])
        .size(440.0, 0.0)
        .on_close(|a: &mut A, _| a.over = None)
}

pub fn flow(app: &A) -> Option<Dialog<A>> {
    let flow = app.accounts.flow.as_ref()?;
    let service = app.accounts.services.get(flow.service)?.name();
    let account = flow.unlocks.as_ref().and_then(|id| app.accounts.get(id));
    let cancel = |label: &str| {
        Button::new("flow-cancel", label).on_press(|a: &mut A, ev: &mut Event<'_>| a.end_flow(ev))
    };
    let waits = |says: &str| {
        let row = hbox(12.0).centered();
        row.child(Spinner::new(24.0)).child(Label::new(says))
    };
    let wrong = |problem: &tuna_accounts::Problem| {
        ActionRow::new("flow-error", problem.says.clone()).error(true)
    };
    let (title, content, go) = match &flow.shown {
        Shown::Starting => {
            let content = vbox(24.0).margin(12.0, 12.0);
            let content = match &flow.problem {
                Some(problem) => content.child(PreferencesGroup::new().row(wrong(problem))),
                None => content.child(waits("One moment…")),
            };
            let again = Button::new("flow-again", "Try Again")
                .enabled(flow.problem.is_some())
                .on_press(|a: &mut A, ev| a.start_flow_again(ev));
            (service.to_owned(), content, again)
        }
        Shown::Form(form) => {
            let mut group = PreferencesGroup::new();
            // Whose password is asked for.
            let says = match account {
                Some(held) if form.says.is_empty() => {
                    format!("{}, {}", held.saved.name, held.service_name)
                }
                _ => form.says.clone(),
            };
            if !says.is_empty() {
                group = group.description(says);
            }
            for (n, field) in form.fields.iter().enumerate() {
                group = group_with(group, flow, field, n + 1 == form.fields.len());
            }
            if let Some(problem) = &flow.problem {
                group = group.row(wrong(problem));
            }
            let mut content = vbox(24.0).margin(12.0, 12.0).child(group);
            if !form.others.is_empty() {
                let rows = form.others.iter().map(|(id, label)| {
                    let id = id.clone();
                    ButtonRow::new(format!("other-{id}"), label.clone())
                        .enabled(!flow.busy)
                        .on_activated(move |a: &mut A, ev| {
                            a.answer_flow(Answer::Other(id.clone()), ev);
                        })
                });
                content = content.child(PreferencesGroup::new().rows(rows.collect::<Vec<_>>()));
            }
            if flow.busy {
                content = content.child(waits("One moment…"));
            }
            let go = Button::new("flow-go", form.go.clone())
                .style(ButtonStyle::Suggested)
                .enabled(!flow.busy)
                .on_press(|a: &mut A, ev| a.answer_form(ev));
            (form.title.clone(), content, go)
        }
        Shown::Browser { says, .. } | Shown::Wait { says, .. } => {
            let mut group = PreferencesGroup::new().description(says.clone());
            if let Shown::Wait {
                code: Some(code), ..
            } = &flow.shown
            {
                group = group.row(
                    ActionRow::new("flow-code", "Compare This")
                        .property()
                        .subtitle(code.clone()),
                );
            }
            let content = vbox(24.0).margin(12.0, 12.0);
            let content = match &flow.problem {
                Some(problem) => content.child(group.row(wrong(problem))),
                None => content.child(group).child(waits("Waiting…")),
            };
            let back = Button::new("flow-back", "Back")
                .on_press(|a: &mut A, ev| a.answer_flow(Answer::Back, ev));
            (service.to_owned(), content, back)
        }
    };
    let dialog = Dialog::new(title, content).size(460.0, 0.0);
    let dialog = dialog.answers(cancel("Cancel"), go);
    Some(dialog.on_close(|a: &mut A, ev| a.end_flow(ev)))
}

fn set(a: &mut A, id: &str, text: String) {
    if let Some(flow) = &mut a.accounts.flow {
        flow.typed.insert(id.to_owned(), Zeroizing::new(text));
    }
}

fn group_with(
    group: PreferencesGroup<A>,
    flow: &Flow,
    field: &Field,
    last: bool,
) -> PreferencesGroup<A> {
    let key = format!("flow-{}", field.id);
    let id = field.id.clone();
    let value = flow.typed.get(&id).map_or("", |v| v.as_str());
    match &field.kind {
        Kind::Choice(choices) => {
            let choices = choices.iter().map(|(id, label)| Choice::new(id, label));
            group.row(
                ComboRow::new(key, field.label.clone(), choices.collect::<Vec<_>>())
                    .selected(value)
                    .enabled(!flow.busy)
                    .on_select(move |a: &mut A, to, _| set(a, &id, to)),
            )
        }
        Kind::Switch => group.row(
            SwitchRow::new(key, field.label.clone())
                .active(value == "true")
                .enabled(!flow.busy)
                .on_toggle(move |a: &mut A, on, _| set(a, &id, on.to_string())),
        ),
        Kind::Text | Kind::Secret | Kind::Code => {
            let wrong = flow.problem.as_ref().and_then(|p| p.field.as_ref());
            let mut row = EntryRow::new(key, field.label.clone());
            if field.kind == Kind::Secret {
                row = row.secret();
            }
            group.row(
                row.text(value)
                    .error(wrong == Some(&field.id))
                    .enabled(!flow.busy)
                    .on_change(move |a: &mut A, text, _| set(a, &id, text))
                    .on_activate(move |a: &mut A, ev| {
                        if last {
                            a.answer_form(ev);
                        }
                    }),
            )
        }
    }
}

pub fn again(app: &A, again: &Again) -> Dialog<A> {
    let held = app.accounts.get(&again.account);
    let name = held.map_or("", |h| h.service_name);
    let mut group = PreferencesGroup::new()
        .description("This login asks for your master password each time.")
        .row(
            EntryRow::new("again", "Master Password")
                .secret()
                .autofocus()
                .error(again.problem.is_some())
                .text(again.password.as_str())
                .on_change(|a: &mut A, text, _| {
                    if let Some(Over::Again(again)) = &mut a.over {
                        again.password = Zeroizing::new(text);
                    }
                })
                .on_activate(|a: &mut A, ev| a.answer_again(ev)),
        );
    if let Some(problem) = &again.problem {
        group = group.row(ActionRow::new("again-error", problem.clone()).error(true));
    }
    Dialog::new(name, vbox(0.0).margin(12.0, 12.0).child(group))
        .size(440.0, 0.0)
        .answers(
            Button::new("again-cancel", "Cancel").on_press(|a: &mut A, ev| a.close_again(ev)),
            Button::new("again-go", "Continue")
                .style(ButtonStyle::Suggested)
                .on_press(|a: &mut A, ev| a.answer_again(ev)),
        )
        .on_close(|a: &mut A, ev| a.close_again(ev))
}
