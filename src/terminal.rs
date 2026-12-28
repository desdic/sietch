//! A terminal of the container's own.
//!
//! A program that has the user's real terminal can change its settings, read
//! what is typed after it was moved to the background, and on some kernels
//! even type into it. So it gets a new one, and the worker process copies
//! between them.

use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use nix::pty::{openpty, Winsize};
use nix::sys::termios::{cfmakeraw, tcgetattr, tcsetattr, SetArg, Termios};
use nix::unistd::{fchown, getpgrp, setsid, tcgetpgrp, Uid};

use crate::output;

/// Whether the user's terminal is in raw mode, where lines need a "\r" too.
static RAW: AtomicBool = AtomicBool::new(false);

pub fn line_end() -> &'static str {
    if RAW.load(Ordering::Relaxed) {
        "\r\n"
    } else {
        "\n"
    }
}

pub struct Terminal {
    /// sietch's end of the new terminal.
    master: OwnedFd,
    /// The container's end. Closed in sietch once init has it.
    slave: Option<OwnedFd>,
    /// Which of stdin, stdout and stderr were terminals.
    replace: [bool; 3],
    /// Whether to pass on what the user types.
    interactive: bool,
    settings: Termios,
}

impl Terminal {
    /// Returns None if sietch was not started from a terminal.
    pub fn open(owner: Uid) -> Result<Option<Self>> {
        let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
        let replace = [stdin.is_terminal(), stdout.is_terminal(), stderr.is_terminal()];
        let streams = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];
        let Some(first) = replace.iter().position(|is_terminal| *is_terminal) else {
            return Ok(None);
        };

        let settings = tcgetattr(streams[first])?;
        let size = window_size(streams[first])?;
        let pty = openpty(&size, &settings).context("cannot create a terminal")?;
        // Lets the program open it again, for example as /dev/stdout.
        fchown(&pty.slave, Some(owner), None)?;
        // With only one of them, such as in `sietch ... | less`, another
        // program may be the one that reads the terminal. A background job must
        // not touch it either.
        let interactive =
            replace[0] && replace[1] && tcgetpgrp(streams[0]).is_ok_and(|group| group == getpgrp());
        Ok(Some(Self {
            master: pty.master,
            slave: Some(pty.slave),
            replace,
            interactive,
            settings,
        }))
    }

    /// In init: swap the user's terminal for the new one.
    pub fn enter(&self) -> Result<()> {
        let slave = self.slave.as_ref().context("the terminal is already closed")?;
        let null = File::open("/dev/null")?;
        for (fd, _) in self.replace.iter().enumerate().filter(|(_, replace)| **replace) {
            let new = if fd == 0 && !self.interactive { null.as_raw_fd() } else { slave.as_raw_fd() };
            // SAFETY: only replaces one of the standard streams.
            if unsafe { libc::dup2(new, fd as RawFd) } < 0 {
                return Err(io::Error::last_os_error()).context("cannot replace the terminal");
            }
        }
        // Init outlives this function, and must not keep sietch's end open.
        // SAFETY: init is a separate process that never uses these again.
        unsafe {
            libc::close(self.master.as_raw_fd());
            libc::close(slave.as_raw_fd());
        }
        Ok(())
    }

    /// In sietch, once init has its own end. Dropping this restores the
    /// user's terminal.
    pub fn begin(&mut self) -> Result<()> {
        self.slave = None;
        if self.interactive {
            let mut raw = self.settings.clone();
            cfmakeraw(&mut raw);
            tcsetattr(io::stdin(), SetArg::TCSADRAIN, &raw)?;
            RAW.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn master_fd(&self) -> RawFd {
        self.master.as_raw_fd()
    }

    /// In the worker. The thread ends when the container is gone, and nothing
    /// is left to read.
    pub fn start_copying(&self) -> Result<JoinHandle<()>> {
        if self.interactive {
            RAW.store(true, Ordering::Relaxed);
            let mut master = File::from(self.master.try_clone()?);
            // Never joined, as it may be waiting for a key.
            thread::spawn(move || io::copy(&mut io::stdin().lock(), &mut master));
        }
        let (master, to_stdout) = (File::from(self.master.try_clone()?), self.replace[1]);
        Ok(thread::spawn(move || output::copy(master, to_stdout)))
    }

    /// Pass on a new window size.
    pub fn resize(&self) {
        let first = self.replace.iter().position(|is_terminal| *is_terminal);
        // SAFETY: the standard streams stay open for as long as sietch runs.
        let stream = unsafe { BorrowedFd::borrow_raw(first.unwrap_or(0) as RawFd) };
        if let Ok(size) = window_size(stream) {
            // SAFETY: passes a valid struct, which the kernel only reads.
            unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if RAW.swap(false, Ordering::Relaxed) {
            let _ = tcsetattr(io::stdin(), SetArg::TCSADRAIN, &self.settings);
        }
    }
}

/// Leave the user's session, so that /dev/tty does not lead to their terminal,
/// and make the container's own the one that belongs to this program.
pub fn start_session() -> Result<()> {
    setsid().context("cannot create a session")?;
    if let Some(fd) = (0..3).find(|fd| {
        // SAFETY: only asks about a descriptor.
        unsafe { libc::isatty(*fd) == 1 }
    }) {
        // SAFETY: takes a number and no pointers.
        if unsafe { libc::ioctl(fd, libc::TIOCSCTTY, 0) } < 0 {
            return Err(io::Error::last_os_error()).context("cannot take over the terminal");
        }
    }
    Ok(())
}

fn window_size(terminal: BorrowedFd) -> Result<Winsize> {
    let mut size = Winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: the kernel writes to a struct of the right type.
    if unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCGWINSZ, &mut size) } < 0 {
        return Err(io::Error::last_os_error()).context("cannot get the terminal's size");
    }
    Ok(size)
}
