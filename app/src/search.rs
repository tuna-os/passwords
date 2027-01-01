//! Finds logins from the overview of GNOME and Tuna Desktop (`org.gnome.Shell.SearchProvider2`).
//!
//! It gives the titles and user names of an open database, never a secret, and nothing of a locked
//! one. Choosing one opens it in the app.

use std::collections::HashMap;
use std::sync::mpsc::channel;
use std::time::Duration;

use adw::Handle;
use gio::glib::{self, Variant, variant::ToVariant};
use tuna_vault::EntryId;
use tuna_vault::vault::Scope;

use crate::app::{After, Passwords};

const NAME: &str = "org.tunaos.Passwords.SearchProvider";
const PATH: &str = "/org/tunaos/Passwords/SearchProvider";
const INTERFACE: &str = r#"<node><interface name="org.gnome.Shell.SearchProvider2">
<method name="GetInitialResultSet"><arg type="as" direction="in"/><arg type="as" direction="out"/></method>
<method name="GetSubsearchResultSet"><arg type="as" direction="in"/><arg type="as" direction="in"/><arg type="as" direction="out"/></method>
<method name="GetResultMetas"><arg type="as" direction="in"/><arg type="aa{sv}" direction="out"/></method>
<method name="ActivateResult"><arg type="s" direction="in"/><arg type="as" direction="in"/><arg type="u" direction="in"/></method>
<method name="LaunchSearch"><arg type="as" direction="in"/><arg type="u" direction="in"/></method>
</interface></node>"#;
/// A desktop shows fewer.
const MOST: usize = 20;

/// Serves searches for as long as the app runs.
pub fn serve(handle: Handle<Passwords>) {
    std::thread::spawn(move || {
        let context = glib::MainContext::new();
        let _ = context.with_thread_default(|| {
            if let Err(e) = offer(handle) {
                eprintln!("tuna-passwords: no search from the overview: {e}");
                return;
            }
            glib::MainLoop::new(Some(&context), false).run();
        });
    });
}

fn offer(handle: Handle<Passwords>) -> Result<(), glib::Error> {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)?;
    let node = gio::DBusNodeInfo::for_xml(INTERFACE)?;
    let interface = node.lookup_interface("org.gnome.Shell.SearchProvider2");
    let interface = interface.expect("it is in the text above");
    bus.register_object(PATH, &interface)
        .method_call(move |_, _, _, _, method, parameters, call| {
            call.return_value(Some(&answer(&handle, method, &parameters)));
        })
        .build()?;
    // For as long as the app runs.
    let flags = gio::BusNameOwnerFlags::NONE;
    gio::bus_own_name_on_connection(&bus, NAME, flags, |_, _| {}, |_, _| {});
    Ok(())
}

fn answer(handle: &Handle<Passwords>, method: &str, parameters: &Variant) -> Variant {
    let words = |at: usize| -> Vec<String> {
        let words = parameters.try_child_value(at).and_then(|v| v.get());
        words.unwrap_or_default()
    };
    match method {
        "GetInitialResultSet" | "GetSubsearchResultSet" => {
            let terms = words(parameters.n_children().saturating_sub(1));
            let found = ask(handle, move |app| app.found(&terms));
            (found.unwrap_or_default(),).to_variant()
        }
        "GetResultMetas" => {
            let ids = words(0);
            let found = ask(handle, move |app| app.described(&ids));
            (found.unwrap_or_default(),).to_variant()
        }
        "ActivateResult" => {
            let id: String = parameters
                .try_child_get(0)
                .ok()
                .flatten()
                .unwrap_or_default();
            handle.update(move |app, ev| {
                if let Some(id) = app.entry_of(&id) {
                    app.follow_search(After::Entry(id), ev);
                }
            });
            handle.present();
            ().to_variant()
        }
        "LaunchSearch" => {
            let terms = words(0).join(" ");
            handle.update(move |app, ev| app.follow_search(After::Search(terms), ev));
            handle.present();
            ().to_variant()
        }
        _ => ().to_variant(),
    }
}

/// What `f` says of the app, unless that is too busy to answer.
fn ask<T: Send + 'static>(
    handle: &Handle<Passwords>,
    f: impl FnOnce(&Passwords) -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = channel();
    handle.update(move |app, _| {
        app.unused_by_this();
        let _ = tx.send(f(app));
    });
    rx.recv_timeout(Duration::from_secs(2)).ok()
}

impl Passwords {
    /// The ids of the logins with all these words.
    pub(crate) fn found(&self, terms: &[String]) -> Vec<String> {
        let terms = terms.join(" ");
        let Some(vault) = self.vault.as_ref().filter(|_| !terms.trim().is_empty()) else {
            return Vec::new();
        };
        let found = vault.list(Scope::All, &terms);
        found.iter().take(MOST).map(|e| e.id.to_string()).collect()
    }

    pub(crate) fn described(&self, ids: &[String]) -> Vec<HashMap<String, Variant>> {
        let all = self.vault.as_ref().map(|v| v.list(Scope::All, ""));
        let all = all.unwrap_or_default();
        let wanted = ids.iter().filter_map(|id| {
            let entry = all.iter().find(|e| e.id.to_string() == *id)?;
            Some(HashMap::from([
                ("id".to_owned(), id.to_variant()),
                ("name".to_owned(), entry.title.to_variant()),
                ("description".to_owned(), entry.username.to_variant()),
                ("gicon".to_owned(), "dialog-password-symbolic".to_variant()),
            ]))
        });
        wanted.collect()
    }

    fn entry_of(&self, id: &str) -> Option<EntryId> {
        let all = self.vault.as_ref()?.list(Scope::All, "");
        all.iter().map(|e| e.id).find(|e| e.to_string() == id)
    }
}
