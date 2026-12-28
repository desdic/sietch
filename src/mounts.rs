//! Builds the container's filesystem view. Runs in the new mount namespace.
//!
//! Bind sources are opened as detached mounts before `pivot_root` and attached
//! after it. Targets are therefore resolved inside the new root, so a symlink
//! in the image cannot redirect a mount onto the host.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sched::{unshare, CloneFlags};
use nix::sys::wait::waitpid;
use nix::unistd::{chdir, fork, pivot_root, ForkResult};

use crate::config::{MountFlags, MountType, Profile};
use crate::container::write_id_map;

const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

/// What programs commonly need from /proc, besides processes.
const VISIBLE_IN_PROC: [&str; 9] = [
    "cgroups",
    "cpuinfo",
    "filesystems",
    "loadavg",
    "meminfo",
    "stat",
    "sys",
    "uptime",
    "version",
];

/// Where the file mounted on /etc/resolv.conf is kept.
const RESOLV_CONF: &str = "/dev/resolv.conf";

const SYSTEM_FLAGS: MountFlags =
    MountFlags { read_only: false, noexec: true, nosuid: true, nodev: true };

// From linux/mount.h.
const OPEN_TREE_CLONE: libc::c_uint = 1;
const OPEN_TREE_CLOEXEC: libc::c_uint = libc::O_CLOEXEC as libc::c_uint;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x04;
const MOVE_MOUNT_T_SYMLINKS: libc::c_uint = 0x10;
const MOUNT_ATTR_RDONLY: u64 = 0x01;
const MOUNT_ATTR_NOSUID: u64 = 0x02;
const MOUNT_ATTR_NODEV: u64 = 0x04;
const MOUNT_ATTR_NOEXEC: u64 = 0x08;

const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

/// For each mount in the profile, the user namespace that maps its owner.
pub type OwnerMaps = Vec<Option<OwnedFd>>;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Prepare the mounts that use map_owner. Runs on the host, as it needs the
/// host's /proc.
pub fn owner_maps(profile: &Profile) -> Result<OwnerMaps> {
    profile
        .mounts
        .iter()
        .map(|m| match &m.source {
            Some(source) if m.map_owner => map_owner(source, profile.host_ids())
                .with_context(|| format!("cannot map the owner of {}", source.display()))
                .map(Some),
            _ => Ok(None),
        })
        .collect()
}

/// Create a user namespace that maps the owner of `source` to the container's
/// host user. The kernel takes ID mappings for mounts in this form.
fn map_owner(source: &Path, (host_uid, host_gid): (u32, u32)) -> Result<OwnedFd> {
    let owner = fs::metadata(source)?;
    // Otherwise the container could create setuid root programs on the host.
    ensure!(owner.uid() != 0 && owner.gid() != 0, "it belongs to root");

    let (mut ours, mut theirs) = UnixStream::pair()?;
    // SAFETY: sietch is single-threaded at this point.
    match unsafe { fork() }? {
        ForkResult::Child => {
            drop(ours);
            let created = unshare(CloneFlags::CLONE_NEWUSER).is_ok();
            let _ = theirs.write_all(&[u8::from(created)]);
            // Keep the namespace alive until the parent has opened it.
            let _ = theirs.read(&mut [0]);
            // SAFETY: skips cleanup that belongs to the parent process.
            unsafe { libc::_exit(0) }
        }
        ForkResult::Parent { child } => {
            drop(theirs);
            let result = (|| {
                let mut created = [0];
                ours.read_exact(&mut created)?;
                ensure!(created == [1], "cannot create user namespace");
                write_id_map(child, "uid_map", owner.uid(), host_uid)?;
                write_id_map(child, "gid_map", owner.gid(), host_gid)?;
                Ok(File::open(format!("/proc/{child}/ns/user"))?.into())
            })();
            drop(ours);
            waitpid(child, None)?;
            result
        }
    }
}

pub fn setup(profile: &Profile, owner_maps: &OwnerMaps) -> Result<()> {
    // Keep our mounts out of the host's mount namespace, and the reverse.
    mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>)
        .context("cannot make mounts private")?;

    let devices = DEVICES
        .iter()
        .map(|name| open_tree(&Path::new("/dev").join(name)).map(|tree| (*name, tree)))
        .collect::<Result<Vec<_>>>()?;
    let sources = profile
        .mounts
        .iter()
        .map(|m| m.source.as_deref().map(open_tree).transpose())
        .collect::<Result<Vec<_>>>()?;

    enter_rootfs(&profile.rootfs.path)?;

    fs::create_dir_all("/proc")?;
    mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .context("cannot mount /proc")?;
    setup_dev(&devices, &profile.network.dns)?;
    hide_host_info().context("cannot restrict /proc")?;

    for ((m, source), owner_map) in profile.mounts.iter().zip(&sources).zip(owner_maps) {
        match (m.kind, source) {
            (MountType::Bind, Some(tree)) => {
                attach(tree, &m.target, m.flags(), owner_map.as_ref())
            }
            _ => mount_tmpfs(&m.target, m.size.as_deref(), "1777", m.flags()),
        }
        .with_context(|| format!("cannot mount {}", m.target.display()))?;
    }

    if !profile.network.dns.is_empty() {
        let flags = MountFlags { read_only: true, ..SYSTEM_FLAGS };
        attach(&open_tree(Path::new(RESOLV_CONF))?, Path::new("/etc/resolv.conf"), flags, None)
            .context("cannot mount /etc/resolv.conf")?;
    }

    // Last, because creating mount points above needs a writable root.
    set_flags(libc::AT_FDCWD, Path::new("/"), profile.rootfs.flags())
        .context("cannot restrict the root filesystem")
}

fn enter_rootfs(rootfs: &Path) -> Result<()> {
    // pivot_root needs the new root to be a mount point.
    mount(Some(rootfs), rootfs, None::<&str>, MsFlags::MS_BIND, None::<&str>)
        .with_context(|| format!("cannot bind {}", rootfs.display()))?;
    chdir(rootfs)?;
    // Stacks the old root on top of the new one, so no directory is needed
    // for it, then detaches it.
    pivot_root(".", ".").context("pivot_root failed")?;
    umount2(".", MntFlags::MNT_DETACH).context("cannot detach the host's root")?;
    chdir("/")?;
    Ok(())
}

/// Hide everything in /proc that is about the host rather than a process,
/// except for `VISIBLE_IN_PROC`. An allowlist also covers what later kernels add.
fn hide_host_info() -> Result<()> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let (name, kind) = (entry.file_name(), entry.file_type()?);
        let is_process = name.as_bytes().iter().all(u8::is_ascii_digit);
        // The symlinks lead to a process.
        if is_process || kind.is_symlink() || VISIBLE_IN_PROC.iter().any(|v| name == *v) {
            continue;
        }
        if kind.is_dir() {
            let flags = MountFlags { read_only: true, ..SYSTEM_FLAGS };
            mount_tmpfs(&entry.path(), Some("4K"), "000", flags)?;
        } else {
            // Not even this can be opened, as device nodes do not work here.
            attach(&open_tree(Path::new("/dev/null"))?, &entry.path(), SYSTEM_FLAGS, None)?;
        }
    }
    Ok(())
}

fn setup_dev(devices: &[(&str, OwnedFd)], dns: &[IpAddr]) -> Result<()> {
    let dev = Path::new("/dev");
    mount_tmpfs(dev, Some("64K"), "755", SYSTEM_FLAGS).context("cannot mount /dev")?;
    for (name, tree) in devices {
        // These are the only mounts where device nodes may work.
        attach(tree, &dev.join(name), MountFlags { nodev: false, ..SYSTEM_FLAGS }, None)
            .with_context(|| format!("cannot mount /dev/{name}"))?;
    }
    symlink("/proc/self/fd", "/dev/fd")?;
    symlink("/proc/self/fd/0", "/dev/stdin")?;
    symlink("/proc/self/fd/1", "/dev/stdout")?;
    symlink("/proc/self/fd/2", "/dev/stderr")?;
    mount_tmpfs(&dev.join("shm"), Some("64M"), "1777", SYSTEM_FLAGS)
        .context("cannot mount /dev/shm")?;
    if !dns.is_empty() {
        let servers: String = dns.iter().map(|ip| format!("nameserver {ip}\n")).collect();
        fs::write(RESOLV_CONF, servers)?;
    }
    set_flags(libc::AT_FDCWD, dev, MountFlags { read_only: true, ..SYSTEM_FLAGS })
        .context("cannot restrict /dev")
}

fn mount_tmpfs(target: &Path, size: Option<&str>, mode: &str, flags: MountFlags) -> Result<()> {
    fs::create_dir_all(target)?;
    let mut options = format!("mode={mode}");
    if let Some(size) = size {
        options.push_str(&format!(",size={size}"));
    }
    mount(Some("tmpfs"), target, Some("tmpfs"), MsFlags::empty(), Some(options.as_str()))?;
    set_flags(libc::AT_FDCWD, target, flags)
}

/// Copy the mount at `path` into a detached mount.
fn open_tree(path: &Path) -> Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: c_path is a valid C string for the duration of the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot open mount source {}", path.display()));
    }
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Restrict a detached mount and attach it at `target`.
fn attach(
    tree: &OwnedFd,
    target: &Path,
    flags: MountFlags,
    owner_map: Option<&OwnedFd>,
) -> Result<()> {
    if fs::metadata(format!("/proc/self/fd/{}", tree.as_raw_fd()))?.is_dir() {
        fs::create_dir_all(target)?;
    } else if !target.exists() {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        File::create(target)?;
    }

    if let Some(userns) = owner_map {
        let attr = MountAttr {
            attr_set: MOUNT_ATTR_IDMAP,
            attr_clr: 0,
            propagation: 0,
            userns_fd: userns.as_raw_fd() as u64,
        };
        set_attr(tree.as_raw_fd(), Path::new(""), &attr)
            .context("cannot map the owner; the filesystem may not support it")?;
    }
    set_flags(tree.as_raw_fd(), Path::new(""), flags)?;
    let c_target = CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: both paths are valid C strings for the duration of the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            c_target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_SYMLINKS,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error()).context("move_mount failed");
    }
    Ok(())
}

/// Add restrictions to a mount. An empty path means the mount `fd` refers to.
fn set_flags(fd: RawFd, path: &Path, flags: MountFlags) -> Result<()> {
    let attr_set = [
        (flags.read_only, MOUNT_ATTR_RDONLY),
        (flags.noexec, MOUNT_ATTR_NOEXEC),
        (flags.nosuid, MOUNT_ATTR_NOSUID),
        (flags.nodev, MOUNT_ATTR_NODEV),
    ]
    .iter()
    .filter(|(enabled, _)| *enabled)
    .fold(0, |set, (_, attr)| set | attr);
    set_attr(fd, path, &MountAttr { attr_set, attr_clr: 0, propagation: 0, userns_fd: 0 })
}

fn set_attr(fd: RawFd, path: &Path, attr: &MountAttr) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let at_flags = if path.as_os_str().is_empty() { libc::AT_EMPTY_PATH } else { 0 };
    // SAFETY: attr matches the kernel's struct mount_attr and its size is passed.
    let result = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd,
            c_path.as_ptr(),
            at_flags,
            attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error()).context("mount_setattr failed");
    }
    Ok(())
}
