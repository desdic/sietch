//! Passes on what the container prints to a file, a pipe or a socket.
//!
//! The program gets a pipe of its own instead. It may not have the permission
//! to open the real one as /dev/stderr, which many servers do for their logs,
//! and with a file it could change what is already there. The worker process
//! copies from the pipe to the real one.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use nix::fcntl::OFlag;
use nix::sys::stat::{fstat, SFlag};
use nix::unistd::{fchown, pipe2, Uid};

const STDOUT: RawFd = libc::STDOUT_FILENO;
const STDERR: RawFd = libc::STDERR_FILENO;

struct Pipe {
    read: Option<OwnedFd>,
    write: Option<OwnedFd>,
    /// What it replaces.
    streams: Vec<RawFd>,
    /// Device and inode of the original, to recognize it.
    original: (u64, u64),
}

pub struct Output {
    pipes: Vec<Pipe>,
}

impl Output {
    pub fn open(owner: Uid) -> Result<Self> {
        let mut pipes: Vec<Pipe> = Vec::new();
        for stream in [STDOUT, STDERR] {
            // SAFETY: Rust makes sure that the standard streams are open.
            let stat = fstat(unsafe { BorrowedFd::borrow_raw(stream) })?;
            let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
            // The terminal is replaced elsewhere, and /dev/null is harmless.
            if ![SFlag::S_IFIFO, SFlag::S_IFREG, SFlag::S_IFSOCK].contains(&kind) {
                continue;
            }
            let original = (stat.st_dev, stat.st_ino);
            // With `2>&1`, one pipe for both keeps the lines in order.
            if let Some(pipe) = pipes.iter_mut().find(|pipe| pipe.original == original) {
                pipe.streams.push(stream);
                continue;
            }
            let (read, write) = pipe2(OFlag::O_CLOEXEC).context("cannot create a pipe")?;
            fchown(&write, Some(owner), None)?;
            pipes.push(Pipe {
                read: Some(read),
                write: Some(write),
                streams: vec![stream],
                original,
            });
        }
        Ok(Self { pipes })
    }

    /// In init: swap the real streams for the pipes.
    pub fn enter(&self) -> Result<()> {
        for pipe in &self.pipes {
            let Some(write) = &pipe.write else { continue };
            for stream in &pipe.streams {
                // SAFETY: only replaces one of the standard streams.
                if unsafe { libc::dup2(write.as_raw_fd(), *stream) } < 0 {
                    return Err(io::Error::last_os_error()).context("cannot replace the output");
                }
            }
            // With its own copy of this, init would keep the pipe open.
            // SAFETY: init is a separate process that never uses it again.
            unsafe { libc::close(write.as_raw_fd()) };
        }
        Ok(())
    }

    /// In sietch. Otherwise the program would not notice that nobody reads.
    pub fn leave_reading_to_worker(&mut self) {
        for pipe in &mut self.pipes {
            pipe.read = None;
        }
    }

    /// In sietch, once init has its own. The pipes then end with the
    /// container.
    pub fn leave_writing_to_container(&mut self) {
        for pipe in &mut self.pipes {
            pipe.write = None;
        }
    }

    pub fn read_ends(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.pipes.iter().filter_map(|pipe| Some(pipe.read.as_ref()?.as_raw_fd()))
    }

    /// In the worker. The threads end after the container's last output.
    pub fn start_copying(&mut self) -> Vec<JoinHandle<()>> {
        let mut copies = Vec::new();
        for pipe in &mut self.pipes {
            if let Some(read) = pipe.read.take() {
                let to_stdout = pipe.streams[0] == STDOUT;
                copies.push(thread::spawn(move || copy(read.into(), to_stdout)));
            }
        }
        copies
    }
}

/// Copy until `source` ends, or nobody reads the output anymore. The program
/// then finds out as usual, because this closes `source`.
pub fn copy(mut source: File, to_stdout: bool) {
    let mut buffer = vec![0; 64 * 1024];
    while let Ok(length @ 1..) = source.read(&mut buffer) {
        let data = &buffer[..length];
        let written = if to_stdout {
            let mut stdout = io::stdout().lock();
            stdout.write_all(data).and_then(|()| stdout.flush())
        } else {
            io::stderr().write_all(data)
        };
        if written.is_err() {
            break;
        }
    }
}
