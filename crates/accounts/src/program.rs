//! Runs the programs that Bitwarden and 1Password make for this, unseen.
//!
//! They ask their questions on a terminal. This gives them one that nobody sees and types there
//! what the app asked for, so that no password is ever on a command line or in an environment.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
use zeroize::{Zeroize, Zeroizing};

use crate::{Field, Kind, Problem, Why};

/// Settings of this computer that a program needs to reach its server.
const NETWORK: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "ALL_PROXY",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
];
const CERTIFICATES: &str = "/etc/ssl/certs/ca-certificates.crt";

/// A program of a service, and the folder that is all it knows of someone's home.
#[derive(Clone)]
pub struct Program {
    path: PathBuf,
    folder: PathBuf,
    env: Vec<(OsString, OsString)>,
}

/// What a run printed.
pub struct Ran {
    pub out: Zeroizing<String>,
    pub said: String,
    pub ok: bool,
}

/// Where a program is: with the app's Flatpak, or installed.
pub fn find(name: &str) -> Option<PathBuf> {
    let mut places = vec![PathBuf::from("/app/extra/bin")];
    places.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let mut all = places.into_iter().map(|place| place.join(name));
    all.find(|path| path.is_file())
}

impl Program {
    pub fn new(path: &Path, folder: &Path) -> Self {
        let mut program = Self {
            path: path.to_owned(),
            folder: folder.to_owned(),
            env: Vec::new(),
        };
        program.set("PATH", "/app/bin:/usr/bin:/bin");
        program.set("HOME", folder);
        program.set("LANG", "C.UTF-8");
        program.set("TERM", "xterm");
        if Path::new(CERTIFICATES).exists() {
            program.set("NODE_EXTRA_CA_CERTS", CERTIFICATES);
        }
        for name in NETWORK {
            if let Some(value) = std::env::var_os(name) {
                program.set(name, value);
            }
        }
        program
    }

    pub fn set(&mut self, name: &str, value: impl Into<OsString>) {
        self.env.retain(|(known, _)| known != name);
        self.env.push((name.into(), value.into()));
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.path);
        command.args(args).current_dir(&self.folder).env_clear();
        command.envs(self.env.iter().map(|(name, value)| (name, value)));
        command
    }

    /// Runs it to its end. It can't ask anything.
    pub fn run(&self, args: &[&str], secret: Option<(&str, &str)>) -> Result<Ran, Problem> {
        let mut command = self.command(args);
        command.envs(secret).stdin(Stdio::null());
        let done = command.output().map_err(|e| self.missing(&e))?;
        Ok(Ran {
            out: text(done.stdout),
            said: plain(&done.stderr),
            ok: done.status.success(),
        })
    }

    /// Starts it on a terminal of its own, to answer what it asks.
    pub fn talk(&self, args: &[&str]) -> Result<Talk, Problem> {
        let terminal = |e: rustix::io::Errno| {
            Problem::new(Why::Other, format!("There is no terminal for it: {e}"))
        };
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
            .map_err(terminal)?;
        grantpt(&ours).map_err(terminal)?;
        unlockpt(&ours).map_err(terminal)?;
        let name = ptsname(&ours, Vec::new()).map_err(terminal)?;
        let flags =
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC;
        let theirs = rustix::fs::open(name.as_c_str(), flags, rustix::fs::Mode::empty())
            .map_err(terminal)?;
        let mut modes = tcgetattr(&theirs).map_err(terminal)?;
        modes.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&theirs, OptionalActions::Now, &modes).map_err(terminal)?;

        let mut command = self.command(args);
        let stderr = theirs.try_clone().map_err(|e| self.missing(&e))?;
        command.stdin(theirs).stderr(stderr).stdout(Stdio::piped());
        // SAFETY: both calls are plain system calls, which may be made between fork and exec.
        unsafe {
            command.pre_exec(|| {
                rustix::process::setsid()?;
                rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?;
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|e| self.missing(&e))?;
        // It holds the program's end of the terminal, which has to close with the program.
        drop(command);
        let mut pipe = child.stdout.take().expect("it is piped");
        let out = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = pipe.read_to_end(&mut out);
            text(out)
        });
        Ok(Talk {
            child,
            terminal: ours.into(),
            out: Some(out),
            seen: Vec::new(),
        })
    }

    fn missing(&self, e: &std::io::Error) -> Problem {
        let name = self.path.file_name().unwrap_or_default().to_string_lossy();
        Problem::new(Why::Other, format!("“{name}” doesn’t run: {e}"))
    }
}

/// A program that is asking something.
pub struct Talk {
    child: Child,
    terminal: File,
    out: Option<JoinHandle<Zeroizing<String>>>,
    seen: Vec<u8>,
}

pub enum Heard {
    /// It wrote one of the words waited for, by place, and this much so far.
    Asks(usize, String),
    Ended(Ran),
    Nothing,
}

impl Talk {
    /// Waits until it asks with one of `words`, or ends, or the time is over.
    pub fn hear(&mut self, words: &[&str], wait: Duration) -> Heard {
        let end = Instant::now() + wait;
        loop {
            let seen = plain(&self.seen);
            if let Some(at) = words.iter().position(|word| seen.contains(word)) {
                return Heard::Asks(at, seen);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Heard::Nothing;
            }
            if !self.read(left) {
                return Heard::Ended(self.end());
            }
        }
    }

    /// Reads what there is. False once the program has closed its end.
    fn read(&mut self, wait: Duration) -> bool {
        let wait = Timespec {
            tv_sec: wait.as_secs() as _,
            tv_nsec: wait.subsec_nanos() as _,
        };
        let mut ready = [PollFd::new(&self.terminal, PollFlags::IN)];
        match poll(&mut ready, Some(&wait)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        let mut part = [0; 4096];
        match (&self.terminal).read(&mut part) {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.seen.extend_from_slice(&part[..n]);
                true
            }
        }
    }

    fn end(&mut self) -> Ran {
        let ok = self.child.wait().is_ok_and(|status| status.success());
        let out = self.out.take().and_then(|out| out.join().ok());
        Ran {
            out: out.unwrap_or_default(),
            said: plain(&self.seen),
            ok,
        }
    }

    /// Types an answer, as keys.
    pub fn say(&mut self, answer: &str) -> Result<(), Problem> {
        self.seen.clear();
        let mut keys = Zeroizing::new(String::with_capacity(answer.len() + 1));
        // A control character would be a key of its own.
        keys.extend(answer.chars().filter(|c| !c.is_control()));
        keys.push('\r');
        self.press(&keys)
    }

    pub fn press(&mut self, keys: &str) -> Result<(), Problem> {
        let typed = self.terminal.write_all(keys.as_bytes());
        typed.map_err(|e| Problem::new(Why::Other, format!("It doesn’t listen any more: {e}")))
    }
}

impl Drop for Talk {
    fn drop(&mut self) {
        if self.out.is_some() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.seen.zeroize();
    }
}

fn text(bytes: Vec<u8>) -> Zeroizing<String> {
    Zeroizing::new(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

/// What a terminal shows, without colours and movements.
fn plain(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' if chars.as_str().starts_with('[') => {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            '\r' => {}
            c => plain.push(c),
        }
    }
    plain
}

/// The last thing a program said, for a message.
pub fn last_line(said: &str) -> &str {
    let mut lines = said.lines().map(str::trim);
    lines.rfind(|line| !line.is_empty()).unwrap_or_default()
}

/// Whether it couldn't reach its server.
pub fn offline(said: &str) -> bool {
    [
        "ENOTFOUND",
        "EAI_AGAIN",
        "ECONNREFUSED",
        "ECONNRESET",
        "ETIMEDOUT",
        "ENETUNREACH",
        "EHOSTUNREACH",
        "FetchError",
        "fetch failed",
        "certificate",
        "no such host",
        "connection refused",
        "network is unreachable",
        "i/o timeout",
        "context deadline exceeded",
    ]
    .iter()
    .any(|word| said.contains(word))
}

/// Writes a file so that it is whole or not there, and only for its owner.
pub fn write(path: &Path, data: &[u8]) -> Result<(), Problem> {
    use std::os::unix::fs::OpenOptionsExt;
    let new = path.with_extension("new");
    let written = File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)
        .and_then(|mut file| file.write_all(data))
        .and_then(|()| std::fs::rename(&new, path));
    written.map_err(|e| Problem::new(Why::Other, format!("It can’t be kept: {e}")))
}

pub fn field(id: &str, label: &str, kind: Kind, value: &str) -> Field {
    Field {
        id: id.into(),
        label: label.into(),
        kind,
        value: value.into(),
        optional: false,
    }
}

/// How long a code of an `otpauth:` address works.
pub fn period(totp: &str) -> Option<u64> {
    let (_, rest) = totp.split_once("period=")?;
    let period = rest.split('&').next()?.parse().ok()?;
    (period > 0).then_some(period)
}

/// How many seconds a code of now still works.
pub fn left(period: u64) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    period - now.unwrap_or_default().as_secs() % period
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_says_how_long_it_works() {
        assert_eq!(
            period("otpauth://totp/a?secret=b&period=60&digits=8"),
            Some(60)
        );
        assert_eq!(period("otpauth://totp/a?secret=b&period=0"), None);
        assert_eq!(period("JBSWY3DPEHPK3PXP"), None);
    }

    #[test]
    fn a_terminal_shows_only_text() {
        let said = "\u{1b}[2K\u{1b}[G? Master \u{1b}[1mpassword:\u{1b}[22m x\r\n".as_bytes();
        assert_eq!(plain(said), "? Master password: x\n");
    }
}
