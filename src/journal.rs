//! Sends what happens while the program runs to the systemd journal, so that
//! it does not end up between the program's own output.
//!
//! What goes wrong before that is for whoever started sietch, and always
//! goes to stderr.

use std::fmt::Display;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::unistd::write;

use crate::log;

const SOCKET: &str = "/run/systemd/journal/socket";

/// syslog priorities.
#[derive(Clone, Copy)]
pub enum Priority {
    Error = 3,
    Warning = 4,
    Info = 6,
}

struct Journal {
    socket: UnixDatagram,
    name: String,
    /// Different for every run, unlike the name.
    id: String,
}

/// Unset if events go to stderr.
static JOURNAL: OnceLock<Journal> = OnceLock::new();

/// A new ID for this run of a container.
pub fn new_id() -> Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/uuid").context("cannot create an ID")?;
    Ok(id.trim().to_string())
}

/// Use the journal from now on, in this process, if there is one.
pub fn enable(name: &str, id: &str) {
    let connect = || {
        let socket = UnixDatagram::unbound()?;
        socket.connect(SOCKET)?;
        // A journal that hangs must not stop sietch for good.
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        std::io::Result::Ok(socket)
    };
    if let Ok(socket) = connect() {
        let _ = JOURNAL.set(Journal { socket, name: name.to_string(), id: id.to_string() });
    }
}

pub fn is_enabled() -> bool {
    JOURNAL.get().is_some()
}

/// For what is only useful in the journal.
pub fn note(message: impl Display) {
    if is_enabled() {
        event(Priority::Info, message);
    }
}

/// Log to the journal, or to stderr if that is not possible.
pub fn event(priority: Priority, message: impl Display) {
    let message = message.to_string();
    let sent = JOURNAL.get().is_some_and(|journal| {
        let entry = entry(&journal.name, &journal.id, priority, &message);
        // The worker process may not use sendto, which UnixDatagram would.
        write(&journal.socket, &entry).is_ok()
    });
    if !sent {
        log(message);
    }
}

/// See https://systemd.io/JOURNAL_NATIVE_PROTOCOL.
fn entry(name: &str, id: &str, priority: Priority, message: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    for (field, value) in [
        ("SYSLOG_IDENTIFIER", "sietch"),
        ("PRIORITY", &(priority as u8).to_string()),
        ("SIETCH_NAME", name),
        ("SIETCH_ID", id),
        ("MESSAGE", message),
    ] {
        // With its length, so that no value can add fields of its own.
        entry.extend(field.as_bytes());
        entry.push(b'\n');
        entry.extend((value.len() as u64).to_le_bytes());
        entry.extend(value.as_bytes());
        entry.push(b'\n');
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_cannot_add_fields() {
        let entry = entry("web", "1", Priority::Warning, "a\nPRIORITY=0");
        assert!(entry.starts_with(b"SYSLOG_IDENTIFIER\n\x06\0\0\0\0\0\0\0sietch\nPRIORITY\n"));
        assert!(entry.ends_with(b"MESSAGE\n\x0c\0\0\0\0\0\0\0a\nPRIORITY=0\n"));
    }
}
