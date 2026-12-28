//! Handles everything that comes from the program while it runs: its output,
//! what is typed for it, and its violations.
//!
//! This is a process of its own, because it needs no privileges, unlike the
//! rest of sietch. If the program finds a bug in it, that leads to an
//! unprivileged user that can do little more than read and write what is
//! already open. It starts before the eBPF programs are loaded, so it has no
//! access to the rules.

use std::fs;
use std::io::{IoSlice, IoSliceMut, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::panic::{catch_unwind, AssertUnwindSafe};

use anyhow::{anyhow, Context, Result};
use nix::sys::socket::{
    recv, recvmsg, sendmsg, ControlMessage, ControlMessageOwned, MsgFlags,
};
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{fork, write, ForkResult, Pid};

use crate::config::{LogTo, Profile};
use crate::lsm::ViolationLog;
use crate::output::Output;
use crate::terminal::Terminal;
use crate::{journal, log, privileges, report, seccomp};

pub struct Worker {
    pid: Pid,
    socket: Option<UnixStream>,
}

impl Worker {
    /// Must be called while sietch has a single thread.
    pub fn start(
        profile: &Profile,
        id: &str,
        output: &mut Output,
        terminal: Option<&Terminal>,
    ) -> Result<Self> {
        let (ours, theirs) = UnixStream::pair()?;
        // SAFETY: sietch is single-threaded here.
        match unsafe { fork() }.context("cannot fork")? {
            ForkResult::Child => {
                // Unwinding would run cleanup that belongs to the parent.
                let work = || work(profile, id, output, terminal, &theirs);
                let code = match catch_unwind(AssertUnwindSafe(work)) {
                    Ok(Ok(())) => 0,
                    Ok(Err(error)) => {
                        report(&error.context("cannot handle the container's output"));
                        1
                    }
                    Err(_) => 1,
                };
                // SAFETY: skips cleanup for the same reason.
                unsafe { libc::_exit(code) }
            }
            ForkResult::Parent { child } => {
                output.leave_reading_to_worker();
                Ok(Self { pid: child, socket: Some(ours) })
            }
        }
    }

    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// For init, which would otherwise keep the connection open.
    pub fn socket_fd(&self) -> Option<RawFd> {
        self.socket.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Start copying and logging. Returns once the worker is ready.
    pub fn begin(&mut self, events: BorrowedFd) -> Result<()> {
        let socket = self.socket.as_mut().context("the worker has stopped")?;
        let descriptors = [events.as_raw_fd()];
        sendmsg::<()>(
            socket.as_raw_fd(),
            &[IoSlice::new(&[1])],
            &[ControlMessage::ScmRights(&descriptors)],
            MsgFlags::MSG_NOSIGNAL,
            None,
        )
        .context("lost contact with the worker")?;
        socket.read_exact(&mut [0]).map_err(|_| anyhow!("the worker stopped early"))
    }
}

/// Waits until the last output and violations are shown. The container must
/// have stopped.
impl Drop for Worker {
    fn drop(&mut self) {
        self.socket = None;
        if let Ok(WaitStatus::Signaled(_, signal, _)) = waitpid(self.pid, None) {
            log(format_args!("warning: some output may be missing ({})", signal));
        }
    }
}

fn work(
    profile: &Profile,
    run_id: &str,
    output: &mut Output,
    terminal: Option<&Terminal>,
    socket: &UnixStream,
) -> Result<()> {
    // Shown by ps, to tell it from the main process.
    fs::write("/proc/self/comm", "sietch-out")?;
    let mut keep = vec![0, 1, 2, socket.as_raw_fd()];
    keep.extend(output.read_ends());
    keep.extend(terminal.map(Terminal::master_fd));
    close_all_except(&keep)?;
    let id = profile.worker_id();
    privileges::become_user(id, id)?;

    if profile.log_to == LogTo::Journal {
        journal::enable(&profile.name, run_id);
    }

    // The setup can still fail, and then there is nothing to do.
    let Some(events) = receive_events(socket)? else { return Ok(()) };
    let mut violations = ViolationLog::open(events, profile, run_id)?;
    let mut copies = output.start_copying();
    if let Some(terminal) = terminal {
        copies.push(terminal.start_copying()?);
    }
    seccomp::restrict_worker()?;
    // UnixStream would use sendto, which is not allowed anymore.
    write(socket, &[1])?;

    // sietch closes the connection when the container has stopped.
    while recv(socket.as_raw_fd(), &mut [0], MsgFlags::MSG_DONTWAIT) != Ok(0) {
        violations.wait();
    }
    for copy in copies {
        let _ = copy.join();
    }
    violations.finish();
    Ok(())
}

/// Returns None if the connection was closed instead.
fn receive_events(socket: &UnixStream) -> Result<Option<OwnedFd>> {
    let mut data = [0];
    let mut buffer = [IoSliceMut::new(&mut data)];
    let mut space = nix::cmsg_space!(RawFd);
    let message = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut buffer,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    if message.bytes == 0 {
        return Ok(None);
    }
    for part in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(descriptors) = part {
            if let Some(fd) = descriptors.first() {
                // SAFETY: the kernel just created it for this process.
                return Ok(Some(unsafe { OwnedFd::from_raw_fd(*fd) }));
            }
        }
    }
    Err(anyhow!("received no descriptor"))
}

/// The values that own these descriptors are never dropped in the worker.
fn close_all_except(keep: &[RawFd]) -> Result<()> {
    let open: Vec<RawFd> = fs::read_dir("/proc/self/fd")?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    for fd in open.into_iter().filter(|fd| !keep.contains(fd)) {
        // SAFETY: nothing in this process uses it. Fails for the descriptor
        // that read the directory, which is closed already.
        unsafe { libc::close(fd) };
    }
    Ok(())
}
