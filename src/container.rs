//! Starts and supervises the container.
//!
//! sietch (host root, with few capabilities once the program runs)
//! ├─ worker: handles the output and the log, without privileges
//! └─ init: PID 1 in the container; sets up the sandbox, then drops privileges
//!    └─ the program: forked after that, so it never holds any privileges
//!
//! The user namespace is created last. The other namespaces then belong to the
//! host's user namespace, and nothing inside the container has power over them.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{anyhow, ensure, Context, Result};
use nix::errno::Errno;
use nix::sched::{clone, unshare, CloneFlags};
use nix::sys::signal::{kill, signal, SigHandler, SigSet, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{fork, sethostname, setgroups, setsid, ForkResult, Pid, Uid};

use crate::cgroup::{retry_while_dying, Cgroup};
use crate::config::{LogTo, NetworkMode, Profile};
use crate::dryrun::Recording;
use crate::journal::{self, Priority};
use crate::lsm::Lsm;
use crate::mounts::OwnerMaps;
use crate::network::Nat;
use crate::output::Output;
use crate::terminal::{self, Terminal};
use crate::worker::Worker;
use crate::{landlock, log, mounts, network, privileges, report, seccomp, EXIT_SETUP_FAILED};

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const STACK_SIZE: usize = 8 * 1024 * 1024;

/// Which of the optional layers to use.
#[derive(Clone, Copy)]
struct Layers {
    dry_run: bool,
    /// The version of Landlock, if it is used.
    landlock: Option<i32>,
}

/// Run the profile's program and return its exit code. A dry run does not
/// enforce seccomp or eBPF rules, and returns what the program did instead.
///
/// `reload` reads the profile again, for new network rules on SIGUSR1.
pub fn run(
    profile: &Profile,
    dry_run: bool,
    reload: impl Fn() -> Result<Profile>,
) -> Result<(i32, Recording)> {
    let cgroup = Cgroup::create(&profile.cgroup, &profile.name)?;

    let (host_uid, _) = profile.host_ids();
    if profile.user.host_uid.is_none() {
        retry_while_dying(|| ensure_unused(host_uid))?;
    }

    let owner_maps = mounts::owner_maps(profile)?;
    let landlock = if dry_run { None } else { landlock::choose(profile)? };
    let layers = Layers { dry_run, landlock };

    // Blocked here and inherited by init, so both can wait for them.
    supervised_signals().thread_block()?;

    let mut terminal = Terminal::open(Uid::from_raw(host_uid))?;
    let mut output = Output::open(Uid::from_raw(host_uid))?;
    let id = journal::new_id()?;
    let mut worker = Worker::start(profile, &id, &mut output, terminal.as_ref())?;

    let (mut parent_end, child_end) = UnixStream::pair()?;
    let not_for_init = [Some(parent_end.as_raw_fd()), worker.socket_fd()];
    let mut child_end = Some(child_end);
    let init_streams = (terminal.as_ref(), &output);
    let init_main = move || -> isize {
        // Without this, init would not notice sietch dying during setup.
        for fd in not_for_init.into_iter().flatten() {
            // SAFETY: these are init's own copies, and it never uses them.
            unsafe { libc::close(fd) };
        }
        let result = match child_end.take() {
            Some(sync) => init(profile, &owner_maps, init_streams, sync, layers),
            None => Ok(EXIT_SETUP_FAILED),
        };
        result.unwrap_or_else(|error| {
            report(&error);
            EXIT_SETUP_FAILED
        }) as isize
    };

    let mut namespaces = CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUTS;
    if profile.network.mode != NetworkMode::Host {
        namespaces |= CloneFlags::CLONE_NEWNET;
    }
    let mut stack = vec![0u8; STACK_SIZE];
    // SAFETY: sietch is single-threaded, and without CLONE_VM init gets its
    // own copy of the memory, including the stack.
    let init_pid =
        unsafe { clone(Box::new(init_main), &mut stack, namespaces, Some(libc::SIGCHLD)) }
            .context("cannot create namespaces")?;
    // After starting the others, so they do not have the connection.
    if !dry_run && profile.log_to == LogTo::Journal {
        journal::enable(&profile.name, &id);
        journal::log_held();
    }

    // Both have to stay until the container has stopped.
    let mut begin = |lsm: &Lsm| -> Result<()> {
        output.leave_writing_to_container();
        if let Some(terminal) = &mut terminal {
            terminal.begin()?;
        }
        worker.begin(lsm.events()?.as_fd())?;
        privileges::keep_only(needed_capabilities(profile, dry_run))
    };
    let prepared =
        prepare_init(init_pid, &cgroup, profile, &mut parent_end, layers, &mut begin);
    let (lsm, _nat) = match prepared {
        Ok(kept) => kept,
        Err(error) => {
            // Init stops when the connection closes. Killing it instead could
            // cut off its own error message, which has the actual cause.
            drop(parent_end);
            let _ = waitpid(init_pid, None);
            return Err(error.context("sandbox setup failed"));
        }
    };
    journal::note(format_args!("started {} as {id}", profile.name));
    let worker_pid = worker.pid();
    let on_exit = |pid| {
        if pid == worker_pid {
            let message =
                "the process that handles output and violations stopped, so the container stops";
            log(message);
            if journal::is_enabled() {
                journal::event(Priority::Error, message);
            }
            let _ = kill(init_pid, Signal::SIGKILL);
        }
    };
    let code = supervise(init_pid, on_exit, |signal| match (signal, &terminal) {
        (Signal::SIGWINCH, Some(terminal)) => terminal.resize(),
        (Signal::SIGUSR1, _) if dry_run => log("a dry run has no rules to reload"),
        (Signal::SIGUSR1, _) => {
            if let Err(error) = reload_network(profile, &lsm, &reload) {
                let error = error.context("cannot reload the network rules");
                journal::event(Priority::Error, format_args!("{error:#}"));
            }
        }
        _ => {
            let _ = kill(init_pid, signal);
        }
    });
    if code.is_err() {
        let _ = kill(init_pid, Signal::SIGKILL);
    }
    // Shows the last output, before anything else is printed.
    drop(worker);
    drop(terminal);
    let code = code?;
    journal::note(format_args!("{} stopped with exit code {code}", profile.name));
    let recording = if dry_run { lsm.recording()? } else { Recording::default() };
    Ok((code, recording))
}

/// What sietch itself does after this: pass on signals, read the profile
/// again, and remove the cgroup, network and firewall table.
fn needed_capabilities(profile: &Profile, dry_run: bool) -> &'static [u32] {
    use privileges::{CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_KILL, CAP_NET_ADMIN};
    match (dry_run, profile.network.mode) {
        // Gives the new profile to the owner of the old one.
        (true, _) => &[CAP_KILL, CAP_DAC_OVERRIDE, CAP_NET_ADMIN, CAP_CHOWN],
        (false, NetworkMode::Nat) => &[CAP_KILL, CAP_DAC_OVERRIDE, CAP_NET_ADMIN],
        (false, _) => &[CAP_KILL, CAP_DAC_OVERRIDE],
    }
}

/// Two names could lead to the same host user, and so could two containers with
/// the same name below different cgroups.
fn ensure_unused(host_uid: u32) -> Result<()> {
    let wanted = host_uid.to_string();
    for entry in fs::read_dir("/proc")?.flatten() {
        // Fails for processes that have stopped, and for what is not a process.
        let status = fs::read_to_string(entry.path().join("status")).unwrap_or_default();
        let ids = status.lines().find_map(|line| line.strip_prefix("Uid:")).unwrap_or_default();
        ensure!(
            !ids.split_whitespace().any(|id| id == wanted),
            "host user {host_uid} is already used by process {}; \
             choose another name, or set user.host_uid",
            entry.file_name().to_string_lossy()
        );
    }
    Ok(())
}

/// Apply the network rules of a changed profile to the running container.
fn reload_network(
    started: &Profile,
    lsm: &Lsm,
    reload: impl Fn() -> Result<Profile>,
) -> Result<()> {
    let new = reload()?;
    ensure!(
        new.network.mode == started.network.mode,
        "changing the network mode needs a restart"
    );
    let changed = lsm.reload_network(&new.network)?;
    let result =
        if changed { "reloaded the network rules" } else { "the network rules have not changed" };
    journal::event(Priority::Info, result);
    let rest = started.changes_needing_restart(&new)?;
    if !rest.is_empty() {
        let changes = rest.join(", ");
        journal::event(
            Priority::Warning,
            format_args!("warning: these changes need a restart: {changes}"),
        );
    }
    Ok(())
}

/// The host's side of the setup, in step with `init`.
fn prepare_init(
    pid: Pid,
    cgroup: &Cgroup,
    profile: &Profile,
    sync: &mut UnixStream,
    layers: Layers,
    begin: &mut dyn FnMut(&Lsm) -> Result<()>,
) -> Result<(Lsm, Option<Nat>)> {
    // Loaded after init was cloned, so init has no descriptors for it.
    let lsm = Lsm::load(profile, cgroup, pid, layers.dry_run, layers.landlock.is_some())?;
    let nat = match profile.network.mode {
        NetworkMode::Nat => Some(Nat::create(pid, &profile.network)?),
        _ => None,
    };
    cgroup.add(pid)?;
    notify(sync)?;

    wait_for_peer(sync)?;
    let (host_uid, host_gid) = profile.host_ids();
    write_id_map(pid, "uid_map", profile.user.uid, host_uid)?;
    write_id_map(pid, "gid_map", profile.user.gid, host_gid)?;
    notify(sync)?;

    // Init's own setup would break the policy, so only start enforcing now.
    wait_for_peer(sync)?;
    lsm.activate()?;
    begin(&lsm)?;
    notify(sync)?;
    Ok((lsm, nat))
}

/// PID 1 in the container.
fn init(
    profile: &Profile,
    owner_maps: &OwnerMaps,
    (terminal, output): (Option<&Terminal>, &Output),
    mut sync: UnixStream,
    layers: Layers,
) -> Result<i32> {
    // Ctrl-C then only reaches sietch, which passes it on.
    setsid().context("cannot create a session")?;

    // The cgroup namespace is rooted at the current cgroup, so join it first.
    wait_for_peer(&mut sync)?;
    unshare(CloneFlags::CLONE_NEWCGROUP).context("cannot create cgroup namespace")?;

    sethostname(profile.hostname.as_deref().unwrap_or(&profile.name))
        .context("cannot set hostname")?;
    if profile.network.mode != NetworkMode::Host {
        network::enable_loopback()?;
    }
    mounts::setup(profile, owner_maps)?;
    setgroups(&[]).context("cannot drop supplementary groups")?;

    unshare(CloneFlags::CLONE_NEWUSER).context("cannot create user namespace")?;
    notify(&mut sync)?;
    wait_for_peer(&mut sync)?;

    privileges::drop_all(&profile.user)?;
    // Changing user resets this, so it has to come after.
    die_with_parent()?;

    notify(&mut sync)?;
    wait_for_peer(&mut sync)?;
    drop(sync);
    if let Some(terminal) = terminal {
        terminal.enter()?;
    }
    output.enter()?;

    // SAFETY: init is single-threaded.
    match unsafe { fork() }.context("cannot fork")? {
        ForkResult::Child => {
            report(&exec(profile, layers).context(format!("cannot run {}", profile.command[0])));
            // SAFETY: skips cleanup that belongs to the parent process.
            unsafe { libc::_exit(EXIT_SETUP_FAILED) }
        }
        ForkResult::Parent { child } => supervise(child, |_| {}, |signal| {
            // For sietch itself, but both have the same name.
            if signal == Signal::SIGUSR1 {
                return;
            }
            // A terminal sends these to everything in the foreground.
            let group = matches!(signal, Signal::SIGINT | Signal::SIGQUIT);
            if !group || kill(Pid::from_raw(-child.as_raw()), signal).is_err() {
                // It may not have its own process group yet.
                let _ = kill(child, signal);
            }
        }),
    }
}

/// Replace this process with the program. Only returns on failure.
fn exec(profile: &Profile, layers: Layers) -> anyhow::Error {
    let prepare = || -> Result<()> {
        // Descriptors sietch inherited could refer to files on the host.
        close_on_exec_from(3)?;
        // Ignored signals are inherited. Rust ignores SIGPIPE, and a shell
        // ignores SIGINT for background jobs.
        for number in Signal::iterator() {
            // SAFETY: restores the default action; no handler is installed.
            // Fails for SIGKILL and SIGSTOP, which always have it.
            let _ = unsafe { signal(number, SigHandler::SigDfl) };
        }
        SigSet::empty().thread_set_mask()?;
        terminal::start_session()?;
        if let Some(version) = layers.landlock {
            landlock::apply(profile, version)?;
        }
        Ok(())
    };
    if let Err(error) = prepare() {
        return error;
    }
    // Command could do this too, but its error would not say which one failed.
    let dir = &profile.working_dir;
    if let Err(error) = std::env::set_current_dir(dir) {
        return anyhow::Error::new(error).context(format!("cannot start in {}", dir.display()));
    }
    let (filter, on_violation) = (profile.seccomp.clone(), profile.on_violation);
    let mut command = Command::new(&profile.command[0]);
    // Runs right before execve, so the profile does not have to allow the
    // syscalls sietch itself needs to get here.
    // SAFETY: this process is single-threaded, so the hook may allocate.
    unsafe {
        command.pre_exec(move || {
            if layers.dry_run {
                return Ok(());
            }
            seccomp::apply(&filter, on_violation).map_err(|e| io::Error::other(format!("{e:#}")))
        });
    }
    command
        .args(&profile.command[1..])
        .env_clear()
        .env("PATH", DEFAULT_PATH)
        .envs(&profile.env)
        .exec()
        .into()
}

fn supervised_signals() -> SigSet {
    let mut set = SigSet::empty();
    for signal in [
        Signal::SIGCHLD,
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGINT,
        Signal::SIGQUIT,
        Signal::SIGUSR1,
        Signal::SIGWINCH,
    ] {
        set.add(signal);
    }
    set
}

/// Wait for `child`, reaping orphans and passing on signals meanwhile.
/// `on_exit` is called for other processes that have stopped.
fn supervise(child: Pid, on_exit: impl Fn(Pid), pass_on: impl Fn(Signal)) -> Result<i32> {
    let signals = supervised_signals();
    loop {
        match signals.wait()? {
            Signal::SIGCHLD => {
                if let Some(code) = reap(child, &on_exit)? {
                    return Ok(code);
                }
            }
            signal => pass_on(signal),
        }
    }
}

/// Reap everything that has exited. Returns the exit code of `child` if it has.
fn reap(child: Pid, on_exit: impl Fn(Pid)) -> Result<Option<i32>> {
    let mut code = None;
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, status)) if pid == child => code = Some(status),
            Ok(WaitStatus::Signaled(pid, signal, _)) if pid == child => {
                code = Some(128 + signal as i32)
            }
            Ok(WaitStatus::StillAlive) | Err(Errno::ECHILD) => return Ok(code),
            Ok(status) => {
                if let Some(pid) = status.pid() {
                    on_exit(pid);
                }
            }
            Err(Errno::EINTR) => {}
            Err(e) => return Err(e).context("cannot wait for the program"),
        }
    }
}

pub fn write_id_map(pid: Pid, file: &str, inside: u32, outside: u32) -> Result<()> {
    fs::write(format!("/proc/{pid}/{file}"), format!("{inside} {outside} 1\n"))
        .with_context(|| format!("cannot write {file}"))
}

fn notify(sync: &mut UnixStream) -> Result<()> {
    sync.write_all(&[1]).context("lost contact during setup")
}

fn wait_for_peer(sync: &mut UnixStream) -> Result<()> {
    sync.read_exact(&mut [0]).map_err(|_| anyhow!("the other process stopped early"))
}

fn die_with_parent() -> Result<()> {
    // SAFETY: takes a signal number and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } < 0 {
        return Err(io::Error::last_os_error()).context("cannot set the parent death signal");
    }
    Ok(())
}

fn close_on_exec_from(first: libc::c_uint) -> Result<()> {
    // SAFETY: only sets a flag on this process's own descriptors.
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error()).context("cannot close inherited descriptors");
    }
    Ok(())
}
