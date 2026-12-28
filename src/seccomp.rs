//! The syscall allowlist, and filters for arguments of allowed syscalls.
//!
//! These are separate filters. The kernel runs all of them and uses the
//! strictest answer.

use anyhow::{ensure, Context, Result};
use libseccomp::{ScmpAction, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall};

use crate::config::{Seccomp, Violation};

/// Flags for `clone` that create namespaces. Those give a program access to
/// much more of the kernel.
const NAMESPACE_FLAGS: [i32; 7] = [
    libc::CLONE_NEWNS,
    libc::CLONE_NEWCGROUP,
    libc::CLONE_NEWUTS,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWNET,
];

/// Type into a terminal, paste into a console, and load a driver for a terminal.
const REFUSED_IOCTLS: [u64; 3] = [libc::TIOCSTI, libc::TIOCLINUX, libc::TIOCSETD];

/// What the worker process still needs once it runs. It cannot open files,
/// create sockets or start programs.
const WORKER_SYSCALLS: [&str; 34] = [
    "brk", "clock_gettime", "clock_nanosleep", "close", "epoll_pwait", "epoll_wait", "exit",
    "exit_group", "fstat", "futex", "getpid", "getrandom", "gettid", "madvise", "mmap", "mprotect",
    "mremap", "munmap", "nanosleep", "poll", "read", "readv", "recvfrom", "restart_syscall",
    "rseq", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sched_getaffinity", "sched_yield",
    "set_robust_list", "sigaltstack", "write", "writev",
];

fn violation_action(on_violation: Violation) -> ScmpAction {
    match on_violation {
        Violation::Deny => ScmpAction::Errno(libc::EPERM),
        Violation::Log => ScmpAction::Log,
        Violation::Kill => ScmpAction::KillProcess,
    }
}

/// Refuses some uses of syscalls that the profile allows.
fn build_argument_filter(on_violation: Violation) -> Result<ScmpFilterContext> {
    let mut filter = ScmpFilterContext::new(ScmpAction::Allow)?;
    filter.set_ctl_log(true)?;
    // The allowlist takes care of these.
    filter.set_act_badarch(ScmpAction::Allow)?;
    let action = violation_action(on_violation);
    for flag in NAMESPACE_FLAGS {
        let flag = flag as u64;
        let is_set = ScmpArgCompare::new(0, ScmpCompareOp::MaskedEqual(flag), flag);
        filter.add_rule_conditional(action, ScmpSyscall::from_name("clone")?, &[is_set])?;
    }
    for request in REFUSED_IOCTLS {
        // The kernel ignores the upper half.
        let is_request =
            ScmpArgCompare::new(1, ScmpCompareOp::MaskedEqual(u32::MAX.into()), request);
        filter.add_rule_conditional(action, ScmpSyscall::from_name("ioctl")?, &[is_request])?;
    }
    Ok(filter)
}

/// Makes `clone3` look like it does not exist. Its flags are in memory, where
/// seccomp cannot see them, and programs then use `clone`. This is not a
/// violation, so it is not logged.
fn build_clone3_filter() -> Result<ScmpFilterContext> {
    let mut filter = ScmpFilterContext::new(ScmpAction::Allow)?;
    filter.set_act_badarch(ScmpAction::Allow)?;
    filter.add_rule(ScmpAction::Errno(libc::ENOSYS), ScmpSyscall::from_name("clone3")?)?;
    Ok(filter)
}

/// Build the allowlist. This also checks that every syscall name exists.
fn build(config: &Seccomp, on_violation: Violation) -> Result<ScmpFilterContext> {
    let mut filter = ScmpFilterContext::new(violation_action(on_violation))?;
    // Without this, the kernel does not log calls refused with EPERM.
    filter.set_ctl_log(true)?;
    // Other ABIs, such as 32-bit x86, number their syscalls differently, so
    // the allowlist means nothing for them.
    if on_violation != Violation::Log {
        filter.set_act_badarch(ScmpAction::KillProcess)?;
    } else {
        filter.set_act_badarch(ScmpAction::Log)?;
    }
    // The filter above answers clone3, so a profile that allows it, for example
    // from a dry run, needs clone instead.
    filter.add_rule(ScmpAction::Allow, ScmpSyscall::from_name("clone3")?)?;
    if config.syscalls.iter().any(|name| name == "clone3") {
        filter.add_rule(ScmpAction::Allow, ScmpSyscall::from_name("clone")?)?;
    }
    for name in &config.syscalls {
        let syscall =
            ScmpSyscall::from_name(name).with_context(|| format!("unknown syscall '{name}'"))?;
        filter
            .add_rule(ScmpAction::Allow, syscall)
            .with_context(|| format!("cannot allow syscall '{name}'"))?;
    }
    Ok(filter)
}

pub fn validate(config: &Seccomp, on_violation: Violation) -> Result<()> {
    build(config, on_violation)?;
    ensure!(
        on_violation == Violation::Log || config.syscalls.iter().any(|s| s == "execve"),
        "syscalls must include 'execve', or the program cannot be started"
    );
    Ok(())
}

/// Apply the filters to this process, for good. Needs no_new_privs.
pub fn apply(config: &Seccomp, on_violation: Violation) -> Result<()> {
    build_clone3_filter()?.load().context("cannot load the clone3 filter")?;
    build_argument_filter(on_violation)?.load().context("cannot load the argument filter")?;
    // Last, as it refuses to load any more.
    build(config, on_violation)?.load().context("cannot load the seccomp filter")?;
    Ok(())
}

/// Limit all threads of the worker process. Needs no_new_privs.
pub fn restrict_worker() -> Result<()> {
    let mut filter = ScmpFilterContext::new(ScmpAction::Errno(libc::EPERM))?;
    filter.set_act_badarch(ScmpAction::KillProcess)?;
    filter.set_ctl_tsync(true)?;
    for name in WORKER_SYSCALLS {
        filter.add_rule(ScmpAction::Allow, ScmpSyscall::from_name(name)?)?;
    }
    filter.load().context("cannot load the seccomp filter of the worker")
}
