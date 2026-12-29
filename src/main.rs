mod advice;
mod cgroup;
mod config;
mod container;
mod dryrun;
mod home;
mod include;
mod journal;
mod landlock;
mod loglimit;
mod lsm;
mod mounts;
mod network;
mod output;
mod privileges;
mod seccomp;
mod terminal;
mod worker;

use std::fmt::Display;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{fchown, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};

use config::{Bind, LogTo, NetworkMode, Profile, Publish, Violation};

/// Exit code when the sandbox could not be set up.
pub const EXIT_SETUP_FAILED: i32 = 125;

#[derive(Parser)]
#[command(version, about = "Run a process in a container-like sandbox")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a program in the sandbox described by a profile (needs root)
    Run {
        #[command(flatten)]
        options: ProfileOptions,
        /// Do not show warnings here, only errors. Warnings go to the journal,
        /// if that is where violations are logged
        #[arg(short, long)]
        quiet: bool,
        /// Program and arguments, replacing the profile's command
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run a program without enforcing seccomp and eBPF rules, and write a
    /// profile that allows what it did. Not a sandbox (needs root)
    DryRun {
        #[command(flatten)]
        options: ProfileOptions,
        /// Where to write the new profile; must not exist yet
        #[arg(short, long)]
        output: PathBuf,
        /// Program and arguments, replacing the profile's command
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Validate a profile and point out weak settings, without running anything
    Check {
        #[command(flatten)]
        options: ProfileOptions,
        /// Print the complete profile, with included files and defaults
        #[arg(long)]
        print: bool,
    },
}

#[derive(Args, Clone)]
struct ProfileOptions {
    /// Path to the JSON profile
    #[arg(short, long)]
    config: PathBuf,
    /// Parent cgroup, replacing the profile's cgroup.path
    #[arg(long)]
    cgroup_path: Option<PathBuf>,
    /// Directory in the container to start in, replacing the profile's
    /// working_dir. A leading '~' is HOME from the profile
    #[arg(short, long, value_name = "DIR")]
    working_dir: Option<String>,
    /// Network to use, replacing the profile's network.mode
    #[arg(long, value_enum)]
    network: Option<NetworkMode>,
    /// Where to log violations, replacing the profile's log_to
    #[arg(long, value_enum)]
    log_to: Option<LogTo>,
    /// Make a host file or directory available in the container. Read-only
    /// unless it ends in ':rw'. TARGET defaults to the same path
    #[arg(long, value_name = "SOURCE[:TARGET][:rw]")]
    bind: Vec<Bind>,
    /// Make a port of the container available on the host. PORT is the one in
    /// the container, and defaults to the same number. Needs network mode 'nat'
    #[arg(long, value_name = "[HOST_ADDRESS:]HOST_PORT[:PORT][/udp]")]
    publish: Vec<Publish>,
}

impl ProfileOptions {
    fn load(self, command: Vec<String>, dry_run: bool) -> Result<Profile> {
        let mut profile = Profile::load(&self.config)?;
        if let Some(path) = self.cgroup_path {
            profile.cgroup.path = path;
        }
        if let Some(dir) = self.working_dir {
            profile.working_dir = profile.expand_home(&dir)?.into();
        }
        if let Some(mode) = self.network {
            profile.network.mode = mode;
        }
        if let Some(log_to) = self.log_to {
            profile.log_to = log_to;
        }
        profile.network.publish.extend(self.publish);
        for bind in self.bind {
            // A dry run finds out which rules are really needed.
            profile.add_bind(bind, !dry_run)?;
        }
        if dry_run {
            let base = dryrun::BASE_SYSCALLS.iter().map(|name| name.to_string());
            profile.seccomp.syscalls.extend(base);
        }
        if !command.is_empty() {
            profile.command = command;
        }
        profile.validate()?;
        Ok(profile)
    }
}

fn require_root() -> Result<()> {
    ensure!(nix::unistd::geteuid().is_root(), "sietch must be started as root");
    Ok(())
}

fn dry_run(options: ProfileOptions, output: &Path, command: Vec<String>) -> Result<i32> {
    // Fail before running anything, rather than losing the result.
    ensure!(!output.exists(), "{} already exists", output.display());
    let owner = fs::metadata(&options.config)
        .with_context(|| format!("cannot read profile {}", options.config.display()))?;
    let mut profile = options.load(command, true)?;

    log("warning: dry run, so seccomp and eBPF rules are not enforced; \
         do not run untrusted programs");
    let no_reload = || bail!("a dry run has no rules to reload");
    let (code, recording) = container::run(&profile, true, no_reload)?;
    ensure!(recording.started, "the program did not start, so there is nothing to record");

    dryrun::extend_profile(&mut profile, &recording);
    profile.validate().context("the generated profile is not valid")?;
    let file = File::create_new(output)
        .with_context(|| format!("cannot create {}", output.display()))?;
    // Root made this file, but it belongs with the profile it came from.
    fchown(&file, Some(owner.uid()), Some(owner.gid()))?;
    writeln!(&file, "{}", serde_json::to_string_pretty(&profile)?)?;

    log(format_args!("the program exited with code {code}"));
    log(format_args!(
        "wrote {}; review it before use, as it only covers what the program did this time",
        output.display()
    ));
    Ok(code)
}

fn run() -> Result<i32> {
    match Cli::parse().command {
        Command::Check { options, print } => {
            let profile = options.load(Vec::new(), false)?;
            for warning in advice::warnings(&profile) {
                log(format_args!("warning: {warning}"));
            }
            if print {
                println!("{}", serde_json::to_string_pretty(&profile)?);
            } else {
                let (host_uid, host_gid) = profile.host_ids();
                println!("profile '{}' is valid", profile.name);
                println!("on the host, it runs as user {host_uid} and group {host_gid}");
            }
            Ok(0)
        }
        Command::Run { options, quiet, command } => {
            require_root()?;
            QUIET.store(quiet, Ordering::Relaxed);
            let load = || options.clone().load(command.clone(), false);
            let profile = load()?;
            if profile.on_violation == Violation::Log {
                warn("on_violation is 'log', so violations are allowed; \
                      do not run untrusted programs");
            }
            Ok(container::run(&profile, false, load)?.0)
        }
        Command::DryRun { options, output, command } => {
            require_root()?;
            dry_run(options, &output, command)
        }
    }
}

/// Print a line in one write, as sietch, init and the program share stderr.
pub fn log(message: impl Display) {
    let _ = std::io::stderr().write_all(format!("sietch: {message}{}", terminal::line_end()).as_bytes());
}

/// Set by `run --quiet`.
static QUIET: AtomicBool = AtomicBool::new(false);

pub fn is_quiet() -> bool {
    QUIET.load(Ordering::Relaxed)
}

/// Warn whoever started sietch, or only the journal if they do not want that.
pub fn warn(message: impl Display) {
    let message = format!("warning: {message}");
    if is_quiet() {
        journal::hold(message);
    } else {
        log(message);
    }
}

pub fn report(error: &anyhow::Error) {
    log(format_args!("{error:#}"));
}

fn main() {
    let code = run().unwrap_or_else(|error| {
        report(&error);
        EXIT_SETUP_FAILED
    });
    std::process::exit(code);
}
