//! A second check on files, by the kernel's own Landlock.
//!
//! It is enforced by different code than the eBPF programs, so that a bug in
//! one of them is not enough. Landlock can only allow, and applies to a file or
//! to everything below a directory. So it is less exact than the eBPF rules:
//!
//! - `deny` rules, and creating, renaming and removing names, are up to eBPF.
//! - A rule belongs to the file that exists now, not to its path. Where files
//!   can be replaced, rules therefore apply to the whole mount.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use nix::sys::stat::{fstat, SFlag};

use crate::config::{Landlock, Profile, Violation};
use crate::log;

// From linux/landlock.h.
const EXECUTE: u64 = 1;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;
const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

/// Without version 2, no file could be moved to another directory.
const MIN_VERSION: i32 = 2;

/// Mounted by sietch in every container, and writable.
const SHARED_MEMORY: &str = "/dev/shm";

#[repr(C)]
struct RulesetAttr {
    access_fs: u64,
    access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// The version of Landlock in this kernel, or None if it is not active.
fn kernel_version() -> Option<i32> {
    let none: *const RulesetAttr = std::ptr::null();
    // SAFETY: with this flag, the call only returns a number.
    let version = unsafe {
        libc::syscall(libc::SYS_landlock_create_ruleset, none, 0usize, CREATE_RULESET_VERSION)
    };
    (version > 0).then_some(version as i32)
}

/// The version to use for this profile, or None to go without.
pub fn choose(profile: &Profile) -> Result<Option<i32>> {
    // Landlock cannot allow and only log.
    if profile.landlock == Landlock::Off || profile.on_violation == Violation::Log {
        return Ok(None);
    }
    let version = kernel_version().filter(|version| *version >= MIN_VERSION);
    if version.is_none() {
        ensure!(
            profile.landlock != Landlock::Required,
            "Landlock is not active; add 'landlock' to the lsm= kernel parameter"
        );
        log("warning: Landlock is not active, so only eBPF checks the file rules");
    }
    Ok(version)
}

/// What the rules can control in this version.
fn supported(version: i32) -> u64 {
    let mut access = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | REFER;
    if version >= 3 {
        access |= TRUNCATE;
    }
    access
}

/// Restrict this process for good. Needs no_new_privs.
pub fn apply(profile: &Profile, version: i32) -> Result<()> {
    let scoped = if version >= 6 && !profile.network.host_unix_sockets {
        SCOPE_ABSTRACT_UNIX_SOCKET
    } else {
        0
    };
    let attr = RulesetAttr { access_fs: supported(version), access_net: 0, scoped };
    // SAFETY: the size belongs to the struct. Older kernels accept a longer one
    // if the fields they do not know are zero.
    let ruleset = unsafe {
        let fd = check(libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            size_of::<RulesetAttr>(),
            0,
        ))
        .context("cannot create a Landlock ruleset")?;
        OwnedFd::from_raw_fd(fd as RawFd)
    };

    // eBPF decides about names. Landlock would refuse all moves without this.
    let root = open(Path::new("/"))?.context("cannot open the root directory")?;
    allow(&ruleset, &root, REFER)?;
    for grant in grants(profile) {
        // What does not exist, or is a symbolic link, cannot be used either.
        let Some(target) = open(grant.path)? else { continue };
        let is_dir = is_directory(&target)?;
        let access = match (is_dir, grant.below) {
            (true, true) => grant.access,
            (true, false) => grant.access & READ_DIR,
            (false, _) => grant.access & !READ_DIR,
        } & supported(version);
        if access != 0 {
            allow(&ruleset, &target, access)
                .with_context(|| format!("cannot allow {}", grant.path.display()))?;
        }
    }
    // The terminal is not below the root directory, so no path leads to it.
    for fd in 0..3 {
        // SAFETY: the standard streams are open, and this only asks about them.
        let stream = unsafe { BorrowedFd::borrow_raw(fd) };
        if nix::unistd::isatty(stream)? {
            allow(&ruleset, &stream, READ_FILE | WRITE_FILE)?;
        }
    }

    // SAFETY: takes a descriptor and no pointers.
    let result = unsafe {
        libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0)
    };
    check(result).context("cannot apply the Landlock rules")?;
    Ok(())
}

#[derive(Debug, PartialEq)]
struct Grant<'a> {
    path: &'a Path,
    access: u64,
    /// Whether it is for everything below the path.
    below: bool,
}

fn grants(profile: &Profile) -> Vec<Grant<'_>> {
    let rules = &profile.filesystem;
    [
        (&rules.read, READ_FILE | READ_DIR),
        (&rules.write, WRITE_FILE | TRUNCATE),
        // The kernel reads what it executes.
        (&rules.exec, EXECUTE | READ_FILE),
    ]
    .into_iter()
    .flat_map(|(paths, access)| paths.iter().map(move |rule| (rule, access)))
    .map(|(rule, access)| {
        let (path, below) = match rule.strip_suffix("/**") {
            Some("") => (Path::new("/"), true),
            Some(dir) => (Path::new(dir), true),
            None => (Path::new(rule), false),
        };
        match changing_mount(profile, path) {
            Some(mount) => Grant { path: mount, access, below: true },
            None => Grant { path, access, below },
        }
    })
    .collect()
}

/// The mount that has this path, if files there can be replaced. The mount
/// itself always stays, so rules can be attached to that.
fn changing_mount<'a>(profile: &'a Profile, path: &Path) -> Option<&'a Path> {
    let targets = profile.mounts.iter().map(|mount| mount.target.as_path());
    let mount = targets
        .chain([Path::new(SHARED_MEMORY)])
        .filter(|target| path.starts_with(target))
        .max_by_key(|target| target.components().count());
    match mount {
        Some(target) => (target != path).then_some(target),
        None => {
            let fixed = profile.rootfs.flags().read_only
                || ["/dev", "/proc"].iter().any(|dir| path.starts_with(dir));
            (!fixed).then_some(Path::new("/"))
        }
    }
}

fn open(path: &Path) -> Result<Option<OwnedFd>> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: all zero is a valid value for this struct.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: both pointers are valid, and the size belongs to the struct.
    let result = check(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &how as *const libc::open_how,
            size_of::<libc::open_how>(),
        )
    });
    match result {
        // SAFETY: the kernel just created it for this process.
        Ok(fd) => Ok(Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })),
        Err(error) => match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EACCES) => Ok(None),
            _ => Err(error).with_context(|| format!("cannot open {}", path.display())),
        },
    }
}

fn is_directory(fd: &OwnedFd) -> Result<bool> {
    let mode = SFlag::from_bits_truncate(fstat(fd)?.st_mode);
    Ok(mode & SFlag::S_IFMT == SFlag::S_IFDIR)
}

fn allow(ruleset: &OwnedFd, target: &impl AsRawFd, access: u64) -> Result<()> {
    let rule = PathBeneathAttr { allowed_access: access, parent_fd: target.as_raw_fd() };
    // SAFETY: the type of the rule belongs to the struct.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &rule as *const PathBeneathAttr,
            0,
        )
    };
    check(result).context("cannot add a Landlock rule")?;
    Ok(())
}

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_apply_to_mounts_that_can_change() {
        let mut profile = serde_json::json!({
            "name": "x", "command": ["/x"], "rootfs": { "path": "/usr" },
            "user": { "uid": 1, "gid": 1 },
            "mounts": [
                { "type": "tmpfs", "target": "/tmp" },
                { "type": "bind", "source": "/x", "target": "/data" },
                { "type": "bind", "source": "/y", "target": "/etc/passwd" }
            ],
            "filesystem": {}
        });
        let find = |profile: &serde_json::Value, rule: &str| {
            let mut profile = profile.clone();
            profile["filesystem"]["read"] = serde_json::json!([rule]);
            let profile: Profile = serde_json::from_value(profile).unwrap();
            let grant = &grants(&profile)[0];
            (grant.path.to_str().unwrap().to_string(), grant.below)
        };
        for (rule, path, below) in [
            ("/etc/hosts", "/etc/hosts", false),
            ("/usr/lib/**", "/usr/lib", true),
            ("/**", "/", true),
            ("/dev/null", "/dev/null", false),
            ("/dev/shm/x", "/dev/shm", true),
            // Can be replaced, so the file that is there now does not count.
            ("/tmp/a/b", "/tmp", true),
            ("/data/db.json", "/data", true),
            // Similar names are something else.
            ("/database", "/database", false),
            // Always stays, as it is a mount.
            ("/etc/passwd", "/etc/passwd", false),
        ] {
            assert_eq!(find(&profile, rule), (path.to_string(), below), "{rule}");
        }
        profile["rootfs"]["read_only"] = false.into();
        assert_eq!(find(&profile, "/etc/hosts"), ("/".to_string(), true));
        assert_eq!(find(&profile, "/proc/self"), ("/proc/self".to_string(), false));
    }
}
