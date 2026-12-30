//! One cgroup v2 group per container, at `<path>/<name>`.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use nix::unistd::Pid;

use crate::{config, warn};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const CPU_PERIOD_US: u64 = 100_000;
const MAX_DYING: Duration = Duration::from_secs(5);

pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    pub fn create(config: &config::Cgroup, name: &str) -> Result<Self> {
        let root = Path::new(CGROUP_ROOT);
        ensure!(
            root.join("cgroup.controllers").exists(),
            "cgroup v2 is not mounted at {CGROUP_ROOT}"
        );

        let limits = limits(config);
        let mut controllers: Vec<&str> =
            limits.iter().filter_map(|(file, _)| file.split('.').next()).collect();
        controllers.dedup();

        // A controller is only usable if every ancestor passes it down.
        let mut parent = root.to_path_buf();
        enable_controllers(&parent, &controllers)?;
        for component in config.relative_path().components() {
            parent.push(component);
            match fs::create_dir(&parent) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => {
                    return Err(e)
                        .with_context(|| format!("cannot create cgroup {}", parent.display()))
                }
                _ => enable_controllers(&parent, &controllers)?,
            }
        }

        let path = parent.join(name);
        // Clears a leftover from a crash. The kernel refuses if it is in use.
        retry_while_dying(|| match fs::remove_dir(&path) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                bail!("cgroup {} is in use; is '{name}' already running? ({e})", path.display())
            }
            _ => Ok(()),
        })?;
        fs::create_dir(&path)
            .with_context(|| format!("cannot create cgroup {}", path.display()))?;

        let cgroup = Self { path };
        for (file, value) in &limits {
            write(&cgroup.path.join(file), value)?;
        }
        Ok(cgroup)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The kernel's ID for this cgroup, which is its inode number.
    pub fn id(&self) -> Result<u64> {
        Ok(fs::metadata(&self.path)?.ino())
    }

    /// How deep this cgroup is below the root cgroup.
    pub fn level(&self) -> u32 {
        self.path.components().count() as u32 - Path::new(CGROUP_ROOT).components().count() as u32
    }

    pub fn add(&self, pid: Pid) -> Result<()> {
        write(&self.path.join("cgroup.procs"), &pid.to_string())
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = fs::write(self.path.join("cgroup.kill"), "1");
        // Killed processes take a moment to leave the cgroup.
        for _ in 0..100 {
            if fs::remove_dir(&self.path).is_ok() {
                return;
            }
            sleep(Duration::from_millis(10));
        }
        warn(format_args!("could not remove cgroup {}", self.path.display()));
    }
}

/// If sietch was killed, the kernel kills the container as well, but its
/// processes need a moment to go, and longer the more memory they used. So what
/// looks like a running container may be gone soon.
pub fn retry_while_dying(check: impl Fn() -> Result<()>) -> Result<()> {
    let start = Instant::now();
    loop {
        let result = check();
        if result.is_ok() || start.elapsed() > MAX_DYING {
            return result;
        }
        sleep(Duration::from_millis(20));
    }
}

/// The interface files to write, grouped by controller.
fn limits(config: &config::Cgroup) -> Vec<(&'static str, String)> {
    let mut limits = Vec::new();
    if let Some(cpus) = config.cpus {
        let quota = (cpus * CPU_PERIOD_US as f64).round() as u64;
        limits.push(("cpu.max", format!("{quota} {CPU_PERIOD_US}")));
    }
    if let Some(max) = &config.memory_max {
        limits.push(("memory.max", max.clone()));
    }
    if let Some(max) = &config.memory_swap_max {
        limits.push(("memory.swap.max", max.clone()));
    }
    if let Some(max) = config.pids_max {
        limits.push(("pids.max", max.to_string()));
    }
    for line in &config.io_max {
        limits.push(("io.max", line.clone()));
    }
    limits
}

fn enable_controllers(cgroup: &Path, controllers: &[&str]) -> Result<()> {
    let file = cgroup.join("cgroup.subtree_control");
    let enabled = fs::read_to_string(&file)
        .with_context(|| format!("cannot read {}", file.display()))?;
    for controller in controllers {
        if !enabled.split_whitespace().any(|c| c == *controller) {
            write(&file, &format!("+{controller}"))?;
        }
    }
    Ok(())
}

fn write(file: &Path, value: &str) -> Result<()> {
    fs::write(file, value).with_context(|| format!("cannot write '{value}' to {}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_limits() {
        let config = config::Cgroup {
            cpus: Some(0.5),
            memory_max: Some("256M".into()),
            pids_max: Some(64),
            ..Default::default()
        };
        assert_eq!(
            limits(&config),
            [
                ("cpu.max", "50000 100000".to_string()),
                ("memory.max", "256M".to_string()),
                ("pids.max", "64".to_string()),
            ]
        );
    }
}
