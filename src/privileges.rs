//! Gives up privileges: all of them for the program and for the process that
//! handles its output, and most of them for sietch itself.

use std::{fs, io};

use anyhow::{Context, Result};
use nix::unistd::{setgroups, setresgid, setresuid, Gid, Uid};

use crate::config::User;

const CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const KEYCTL_JOIN_SESSION_KEYRING: libc::c_int = 1;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Capabilities that sietch itself needs until the end.
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_KILL: u32 = 5;
pub const CAP_NET_ADMIN: u32 = 12;

/// For init. Runs in the new user namespace, after its ID maps are written.
pub fn drop_all(user: &User) -> Result<()> {
    // Creating a user namespace would hand the program a new set of
    // capabilities, enough to mount its own filesystems and evade noexec.
    // The limit is per user namespace, so the host is not affected.
    fs::write("/proc/sys/user/max_user_namespaces", "0")
        .context("cannot forbid nested user namespaces")?;

    change_user(user.uid, user.gid)
}

/// For a process on the host.
pub fn become_user(uid: u32, gid: u32) -> Result<()> {
    setgroups(&[]).context("cannot drop supplementary groups")?;
    change_user(uid, gid)?;
    // Keeps other processes of the same user out.
    prctl(libc::PR_SET_DUMPABLE, 0, 0).context("cannot forbid tracing")?;
    Ok(())
}

/// Stay root, but without the capabilities that are not in `keep`.
pub fn keep_only(keep: &[u32]) -> Result<()> {
    let kept = keep.iter().fold(0, |set, cap| set | 1 << cap);
    limit_bounding_set(kept)?;
    set_capabilities(kept)?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0).context("cannot set no_new_privs")?;
    Ok(())
}

fn change_user(uid: u32, gid: u32) -> Result<()> {
    // With an empty bounding set, not even uid 0 gains capabilities on exec.
    // This must come first, because it needs CAP_SETPCAP.
    limit_bounding_set(0)?;

    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
    setresgid(gid, gid, gid).context("cannot change group")?;
    setresuid(uid, uid, uid).context("cannot change user")?;

    // The kernel only clears these on setuid when leaving a mapped uid 0.
    set_capabilities(0)?;

    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0).context("cannot set no_new_privs")?;
    leave_session_keyring()
}

fn prctl(option: libc::c_int, arg2: libc::c_ulong, arg3: libc::c_ulong) -> io::Result<i32> {
    let zero: libc::c_ulong = 0;
    // SAFETY: only used with options that take integer arguments.
    match unsafe { libc::prctl(option, arg2, arg3, zero, zero) } {
        -1 => Err(io::Error::last_os_error()),
        value => Ok(value),
    }
}

/// `kept` has one bit per capability. All that are used are below 32.
fn limit_bounding_set(kept: u32) -> Result<()> {
    for cap in 0..64 {
        // Fails with EINVAL past the last capability the kernel knows.
        match prctl(libc::PR_CAPBSET_READ, cap, 0) {
            Ok(0) => {}
            Ok(_) if cap < 32 && kept & 1 << cap != 0 => {}
            Ok(_) => {
                prctl(libc::PR_CAPBSET_DROP, cap, 0)
                    .with_context(|| format!("cannot drop capability {cap}"))?;
            }
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => break,
            Err(e) => return Err(e).context("cannot read the capability bounding set"),
        }
    }
    Ok(())
}

fn set_capabilities(kept: u32) -> Result<()> {
    let header = CapHeader { version: CAPABILITY_VERSION_3, pid: 0 };
    let none = CapData { effective: 0, permitted: 0, inheritable: 0 };
    let data = [CapData { effective: kept, permitted: kept, ..none }, none];
    // SAFETY: version 3 of the interface reads one header and two data structs.
    let result = unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if result < 0 {
        return Err(io::Error::last_os_error()).context("cannot drop capabilities");
    }
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0)
        .context("cannot clear ambient capabilities")?;
    Ok(())
}

/// Possessing the caller's session keyring would give access to its keys.
fn leave_session_keyring() -> Result<()> {
    let name: *const libc::c_char = std::ptr::null();
    // SAFETY: a null name asks for a new anonymous keyring.
    let result = unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, name) };
    if result < 0 {
        let error = io::Error::last_os_error();
        // Without keyring support in the kernel there is nothing to leave.
        if error.raw_os_error() != Some(libc::ENOSYS) {
            return Err(error).context("cannot leave the session keyring");
        }
    }
    Ok(())
}
