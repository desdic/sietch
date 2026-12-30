//! End-to-end tests that run real containers. They need root, a root
//! filesystem and the programs in tests/programs; `make test-sandbox` provides
//! all three.

use libbpf_rs::{MapCore, MapFlags, MapHandle};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const SIETCH: &str = env!("CARGO_BIN_EXE_sietch");
const PROJECT: &str = env!("CARGO_MANIFEST_DIR");
const HOST_UID: u32 = 101000;
const SETUP_FAILED: i32 = 125;

/// One container's profile, temporary directory and cgroup.
struct Container {
    name: String,
    profile: Value,
    dir: PathBuf,
    /// Name of a network namespace to use as the host's.
    host: Option<String>,
}

struct Finished {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Container {
    fn new(name: &str) -> Self {
        Self::from_example(name, "examples/alpine.json", "rootfs/test")
    }

    /// Starts from an example profile, so that is tested too.
    fn from_example(name: &str, example: &str, rootfs: &str) -> Self {
        // SAFETY: takes no arguments and cannot fail.
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this with `make test-sandbox`");
        let name = format!("test-{name}");
        let dir = std::env::temp_dir().join(format!("sietch-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();

        // Put the example's parts together, so tests can change all of it.
        let path = dir.join("example.json");
        let example = json!({
            "include": [format!("{PROJECT}/{example}")],
            "rootfs": { "path": format!("{PROJECT}/{rootfs}") }
        });
        fs::write(&path, example.to_string()).unwrap();
        let output =
            Command::new(SIETCH).args(["check", "--print", "--config"]).arg(&path).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let mut profile: Value = serde_json::from_slice(&output.stdout).unwrap();
        profile["name"] = json!(name);
        profile["hostname"] = json!("sandbox");
        profile["log_to"] = json!("stderr");
        // A parent of its own, so it can be removed without racing other tests.
        profile["cgroup"]["path"] = json!(format!("sietch-{name}"));
        Self { name, profile, dir, host: None }
    }

    /// Append to a list in the profile, given as a JSON pointer.
    fn add(&mut self, list: &str, values: Value) -> &mut Self {
        let list = self.profile.pointer_mut(list).unwrap().as_array_mut().unwrap();
        list.extend(values.as_array().unwrap().iter().cloned());
        self
    }

    fn remove_syscalls(&mut self, names: &[&str]) -> &mut Self {
        let list = self.profile["seccomp"]["syscalls"].as_array_mut().unwrap();
        list.retain(|name| !names.contains(&name.as_str().unwrap()));
        self
    }

    /// Make tests/programs available in /opt.
    fn with_programs(&mut self) -> &mut Self {
        let source = format!("{PROJECT}/target/test-programs");
        self.add(
            "/mounts",
            json!([{ "type": "bind", "source": source, "target": "/opt", "noexec": false }]),
        );
        self.add("/filesystem/exec", json!(["/opt/**"]))
    }

    fn profile_path(&self) -> PathBuf {
        let path = self.dir.join("profile.json");
        fs::write(&path, self.profile.to_string()).unwrap();
        path
    }

    fn command(&self, subcommand: &str, options: &[&str], program: &[&str]) -> Command {
        let mut command = match &self.host {
            None => Command::new(SIETCH),
            Some(name) => in_network(name, SIETCH),
        };
        command.arg(subcommand).arg("--config").arg(self.profile_path()).args(options);
        if !program.is_empty() {
            command.arg("--").args(program);
        }
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    fn run(&self, program: &[&str]) -> Finished {
        finish(self.command("run", &[], program).spawn().unwrap())
    }

    fn shell(&self, script: &str) -> Finished {
        self.run(&["/bin/sh", "-c", script])
    }

    /// Run each shell command and compare whether it worked with what should
    /// happen.
    fn check(&self, options: &[&str], checks: &[(bool, &str)]) {
        let mut script = String::new();
        for (_, check) in checks {
            assert!(!check.contains('\''), "{check}");
            script += &format!("if sh -c '{check}' >/dev/null 2>&1; then echo 1; else echo 0; fi\n");
        }
        let command = &["/bin/sh", "-c", &script];
        let result = finish(self.command("run", options, command).spawn().unwrap());
        let worked: Vec<bool> = result.stdout.lines().map(|line| line == "1").collect();
        assert_eq!(worked.len(), checks.len(), "{}", result.stderr);

        let wrong: Vec<String> = checks
            .iter()
            .zip(worked)
            .filter(|((expected, _), worked)| expected != worked)
            .map(|((_, check), worked)| {
                format!("{}: {check}", if worked { "wrongly allowed" } else { "wrongly refused" })
            })
            .collect();
        assert!(wrong.is_empty(), "{}\n{}", wrong.join("\n"), result.stderr);
    }

    fn cgroup(&self) -> PathBuf {
        let parent = self.profile["cgroup"]["path"].as_str().unwrap();
        Path::new("/sys/fs/cgroup").join(parent).join(&self.name)
    }

    /// Start a program that keeps running, and wait until it does.
    fn start(&self, subcommand: &str, options: &[&str], program: &[&str]) -> Running {
        let mut command = self.command(subcommand, options, program);
        // Like a terminal would: a process group of its own, and SIGINT not
        // ignored, which background jobs of a shell inherit.
        command.process_group(0);
        // SAFETY: signal() may be called between fork and exec.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let marker = program.join("\0");
        let start = Instant::now();
        while !is_running(&marker) {
            let stopped = child.try_wait().unwrap().is_some();
            if stopped || start.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                let errors = io::read_to_string(child.stderr.take().unwrap()).unwrap();
                panic!("{program:?} did not start: {errors}");
            }
            sleep(Duration::from_millis(20));
        }
        Running(Some(child))
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir(self.cgroup());
        let _ = fs::remove_dir(self.cgroup().parent().unwrap());
    }
}

/// A container in the background, which does not outlive a failing test.
struct Running(Option<Child>);

impl Running {
    fn signal(&self, signal: i32) {
        let id = self.0.as_ref().unwrap().id() as i32;
        // SAFETY: the child has not been waited for, so its ID is still its own.
        assert_eq!(unsafe { libc::kill(id, signal) }, 0);
    }

    /// Like Ctrl-C, which reaches the whole process group.
    fn interrupt(&self) {
        let id = self.0.as_ref().unwrap().id() as i32;
        // SAFETY: start() made the child the leader of its own group.
        assert_eq!(unsafe { libc::kill(-id, libc::SIGINT) }, 0);
    }

    fn finish(mut self) -> Finished {
        finish(self.0.take().unwrap())
    }

    /// Kill sietch itself, without giving it a chance to clean up.
    fn crash(mut self) {
        let mut child = self.0.take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// For a child whose stdout was taken.
fn finish_code(mut child: Child) -> i32 {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code().unwrap();
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("it did not stop");
        }
        sleep(Duration::from_millis(20));
    }
}

fn finish(mut child: Child) -> Finished {
    // Killed by a timer in the background if it hangs.
    let pid = child.id().to_string();
    let mut timer = Command::new("sh")
        .args(["-c", "sleep 30 & trap 'kill $!; exit' TERM; wait; kill -KILL $0", &pid])
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let errors = std::thread::spawn(move || io::read_to_string(stderr).unwrap_or_default());
    let output = Output {
        stdout: io::read_to_string(stdout).unwrap_or_default().into_bytes(),
        stderr: errors.join().unwrap().into_bytes(),
        status: child.wait().unwrap(),
    };
    // SAFETY: the timer has not been waited for, so its ID is still its own.
    unsafe { libc::kill(timer.id() as i32, libc::SIGTERM) };
    timer.wait().unwrap();
    assert_ne!(output.status.signal(), Some(libc::SIGKILL), "sietch did not finish");
    Finished {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Whether a process with exactly this command line exists.
fn is_running(command_line: &str) -> bool {
    let wanted = format!("{command_line}\0");
    let mut processes = fs::read_dir("/proc").unwrap().flatten();
    processes.any(|entry| {
        fs::read(entry.path().join("cmdline")).is_ok_and(|found| found == wanted.as_bytes())
    })
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < Duration::from_secs(20), "gave up waiting for {what}");
        sleep(Duration::from_millis(20));
    }
}

// ---- Isolation -------------------------------------------------------------

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn has_its_own_view_and_no_privileges() {
    let mut container = Container::new("view");
    container.profile["user"]["host_uid"] = json!(HOST_UID);
    container.profile["user"]["host_gid"] = json!(HOST_UID);
    let result = container.shell(
        "id -u; hostname; echo $$; cat /proc/self/cgroup; cat /proc/self/uid_map; \
         grep -E '^(Cap|NoNewPrivs|Seccomp:)' /proc/self/status; env | sort",
    );
    assert_eq!(result.code, 0, "{}", result.stderr);
    let text = result.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    let none = "0000000000000000";
    assert_eq!(
        text,
        format!(
            "1000 sandbox 2 0::/ 1000 {HOST_UID} 1 CapInh: {none} CapPrm: {none} CapEff: {none} \
             CapBnd: {none} CapAmb: {none} NoNewPrivs: 1 Seccomp: 2 HOME=/tmp \
             PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin PWD=/ SHLVL=1 \
             TERM=xterm"
        )
    );
}

/// The kernel has to refuse these even without seccomp and eBPF.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn cannot_undo_the_sandbox() {
    for (name, uid) in [("undo", 1000), ("undo-uid0", 0)] {
        let mut container = Container::new(name);
        container.profile["on_violation"] = json!("log");
        container.profile["user"]["uid"] = json!(uid);
        container.profile["user"]["gid"] = json!(uid);
        // Anyone may write here, so only the mount option can prevent it.
        container.add("/mounts", json!([{ "type": "tmpfs", "target": "/ro" }]));
        container.check(
            &[],
            &[
                (true, "true"),
                (false, "echo x > /x"),
                (false, "echo x > /etc/x"),
                (false, "echo x > /ro/x"),
                (false, "echo x > /dev/x"),
                (true, "echo x > /dev/null"),
                (true, "echo x > /tmp/x"),
                (true, "echo x > /dev/shm/x"),
                (false, "cp /bin/busybox /tmp/true && /tmp/true"),
                (false, "mount -o remount,rw /"),
                (false, "mount -o remount,exec /tmp"),
                (false, "mount -t tmpfs none /mnt"),
                (false, "umount /tmp"),
                (false, "hostname other"),
                (false, "chroot / true"),
                (false, "echo 1 > /proc/sys/kernel/sysrq"),
                (false, "echo 9 > /proc/sys/user/max_user_namespaces"),
                (false, "unshare -U true"),
                (false, "unshare -Urm true"),
                (false, "ls /proc/1/root/"),
                (false, "cat /proc/1/environ"),
            ],
        );
    }
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn image_cannot_redirect_mounts_to_the_host() {
    let mut container = Container::new("symlink");
    let (root, victim) = (container.dir.join("root"), container.dir.join("victim"));
    fs::create_dir(&victim).unwrap();
    let copied = Command::new("cp")
        .arg("-r")
        .arg(format!("{PROJECT}/rootfs/test"))
        .arg(&root)
        .status()
        .unwrap();
    assert!(copied.success());
    symlink(&victim, root.join("app")).unwrap();
    container.profile["rootfs"]["path"] = json!(root);
    container.add("/mounts", json!([{ "type": "tmpfs", "target": "/app", "read_only": false }]));

    let result = container.shell("echo x > /app/x");
    assert_eq!(result.code, SETUP_FAILED);
    assert!(result.stderr.contains("cannot mount /app"), "{}", result.stderr);
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

// ---- Life cycle and limits -------------------------------------------------

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn passes_on_exit_codes_and_signals() {
    let container = Container::new("exit");
    assert_eq!(container.shell("exit 7").code, 7);
    assert_eq!(container.shell("kill -9 $$").code, 128 + libc::SIGKILL);

    let sleeper = ["/bin/sleep", "7001"];
    let child = container.start("run", &[], &sleeper);
    child.signal(libc::SIGTERM);
    assert_eq!(child.finish().code, 128 + libc::SIGTERM);

    let child = container.start("run", &[], &sleeper);
    child.interrupt();
    assert_eq!(child.finish().code, 128 + libc::SIGINT);
    assert!(!container.cgroup().exists());
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn logs_to_files_and_pipes() {
    let container = Container::new("output");
    let path = container.dir.join("log");
    fs::write(&path, "earlier\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let log = fs::OpenOptions::new().append(true).open(&path).unwrap();

    // Opens them by name, in ways that servers do, and tries to empty the file.
    let script = "echo 1; echo 2 >&2; echo 3 > /dev/stdout; echo 4 >> /dev/stderr; \
                  : > /dev/stdout; echo 5; echo 6 >&2";
    let mut command = container.command("run", &[], &["/bin/sh", "-c", script]);
    command.stdout(log.try_clone().unwrap()).stderr(log);
    assert_eq!(command.status().unwrap().code(), Some(0));
    assert_eq!(fs::read_to_string(&path).unwrap(), "earlier\n1\n2\n3\n4\n5\n6\n");

    let result = container.shell(script);
    let output = (result.stdout.as_str(), result.stderr.as_str());
    assert_eq!(output, ("1\n3\n5\n", "2\n4\n6\n"));

    // All of it arrives, and the program notices when nobody reads it anymore.
    let result = container.shell("head -c 3000000 /dev/zero | tr '\\0' x");
    assert_eq!(result.stdout.len(), 3_000_000);
    let mut child = container.command("run", &[], &["/usr/bin/yes"]).spawn().unwrap();
    child.stdout.take().unwrap().read_exact(&mut [0; 10]).unwrap();
    assert_eq!(finish_code(child), 128 + libc::SIGPIPE);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn mounts_single_files() {
    let mut container = Container::new("single-files");
    let files = container.dir.join("files");
    fs::create_dir(&files).unwrap();
    let write = |name: &str, text: &str| {
        let path = files.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::chown(&path, Some(1234), Some(1234)).unwrap();
        path
    };
    let passwd = write("passwd", "kim:x:1000:1000::/tmp:/bin/sh\n");
    write("shadow", "kim:!:1::::::\n");
    // Relative to the profile.
    let mounts = ["passwd", "shadow"].map(|name| {
        json!({ "type": "bind", "source": format!("files/{name}"), "target": format!("/etc/{name}"),
                "map_owner": true })
    });
    container.add("/mounts", json!(mounts));
    let result = container.shell("id -un; cat /etc/shadow; echo x >> /etc/passwd");
    assert_eq!(result.stdout, "kim\nkim:!:1::::::\n", "{}", result.stderr);
    assert_ne!(result.code, 0);
    assert!(!fs::read_to_string(&passwd).unwrap().contains("\nx"));

    // Without map_owner, a private file stays private.
    container.profile["mounts"].as_array_mut().unwrap().last_mut().unwrap()["map_owner"] =
        json!(false);
    assert_eq!(container.shell("cat /etc/shadow").stdout, "");
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn every_name_has_its_own_host_user() {
    let first = Container::new("user-a");
    let mut second = Container::new("user-b");
    let host_uid = |container: &Container| -> u32 {
        let result = container.shell("cat /proc/self/uid_map");
        let map: Vec<&str> = result.stdout.split_whitespace().collect();
        assert_eq!((map[0], map[2]), ("1000", "1"), "{}", result.stderr);
        map[1].parse().unwrap()
    };
    let id = host_uid(&first);
    assert_eq!(host_uid(&first), id);
    assert_ne!(host_uid(&second), id);
    let checked = first.command("check", &[], &[]).output().unwrap();
    assert!(String::from_utf8_lossy(&checked.stdout).contains(&format!("user {id} and group {id}")));

    // The same name below another cgroup would share the user.
    let running = first.start("run", &[], &["/bin/sleep", "7009"]);
    second.profile["name"] = json!(first.name);
    let result = second.shell("true");
    assert_eq!(result.code, SETUP_FAILED);
    assert!(result.stderr.contains("already used by process"), "{}", result.stderr);
    second.profile["user"]["host_uid"] = json!(HOST_UID);
    assert_eq!(second.shell("true").code, 0);
    running.signal(libc::SIGTERM);
    running.finish();
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn dies_with_sietch_and_can_start_again() {
    let container = Container::new("crash");
    let sleeper = ["/bin/sleep", "7002"];
    let child = container.start("run", &[], &sleeper);

    let second = container.run(&["/bin/true"]);
    assert_eq!(second.code, SETUP_FAILED);
    assert!(second.stderr.contains("already running"), "{}", second.stderr);

    child.crash();
    wait_until("the program to die", || !is_running(&sleeper.join("\0")));
    let again = container.run(&["/bin/true"]);
    assert_eq!(again.code, 0, "{}", again.stderr);
}

/// As a service manager does. The old processes may still be dying then.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn starts_again_right_after_a_crash() {
    let mut container = Container::new("restart");
    container.profile["cgroup"]["memory_max"] = json!("1G");
    container.profile["cgroup"]["cpus"] = json!(null);
    // Without this, the host user is looked for as well.
    let user = container.profile["user"].as_object_mut().unwrap();
    let with_host_user = user.clone();
    user.remove("host_uid");
    user.remove("host_gid");
    let without_host_user = user.clone();
    for user in [with_host_user, without_host_user] {
        container.profile["user"] = json!(user);
        // Freeing a lot of memory takes time. This never finds the end of the line,
        // so it keeps everything.
        let child = container.start("run", &[], &["/usr/bin/tail", "-n1", "/dev/zero"]);
        let used = || fs::read_to_string(container.cgroup().join("memory.current")).unwrap();
        wait_until("the memory to be used", || used().trim().parse::<u64>().unwrap() > 500 << 20);
        child.crash();
        let again = container.run(&["/bin/true"]);
        assert_eq!(again.code, 0, "{}", again.stderr);
    }
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn applies_limits() {
    let mut container = Container::new("limits");
    let parent = format!("{}/nested", container.profile["cgroup"]["path"].as_str().unwrap());
    let top = container.cgroup().parent().unwrap().to_path_buf();
    container.profile["cgroup"]["path"] = json!("ignored");

    let options = ["--cgroup-path", parent.as_str()];
    let child = container.start("run", &options, &["/bin/sleep", "7003"]);
    let cgroup = top.join("nested").join(&container.name);
    let limit = |file: &str| fs::read_to_string(cgroup.join(file)).unwrap().trim().to_string();
    let limits = ["cpu.max", "memory.max", "memory.swap.max", "pids.max"].map(limit);
    child.signal(libc::SIGTERM);
    child.finish();
    fs::remove_dir(top.join("nested")).unwrap();
    fs::remove_dir(&top).unwrap();
    assert_eq!(limits, ["50000 100000", "268435456", "0", "64"]);

    container.profile["cgroup"]["path"] = json!("sietch-test-limits");
    let result = container.shell("dd if=/dev/zero of=/dev/null bs=400M count=1; echo $?");
    assert_eq!(result.stdout.trim(), "137", "{}", result.stderr);
    let result = container.shell("i=0; while [ $i -lt 100 ]; do sleep 1 & i=$((i+1)); done");
    assert!(result.stderr.contains("can't fork"), "{}", result.stderr);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn does_not_start_without_every_layer() {
    let mut container = Container::new("setup");
    let missing = json!([{ "type": "bind", "source": "/no/such/dir", "target": "/data" }]);
    container.add("/mounts", missing);
    let result = container.shell("echo started");
    assert_eq!((result.code, result.stdout.as_str()), (SETUP_FAILED, ""));
    assert!(result.stderr.contains("/no/such/dir"), "{}", result.stderr);

    let mut container = Container::new("setup-exec");
    container.profile["filesystem"]["exec"] = json!([]);
    let result = container.shell("echo started");
    assert_eq!((result.code, result.stdout.as_str()), (SETUP_FAILED, ""));
    assert!(result.stderr.contains("denied: exec /bin/busybox"), "{}", result.stderr);
}

// ---- seccomp ---------------------------------------------------------------

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn seccomp_follows_on_violation() {
    let script = "echo started; mkdir /tmp/d; echo $?; ls -d /tmp/d; true";
    for (mode, expected) in [
        ("deny", "started 1".to_string()),
        ("log", "started 0 /tmp/d".to_string()),
        ("kill", format!("started {}", 128 + libc::SIGSYS)),
    ] {
        let mut container = Container::new(&format!("seccomp-{mode}"));
        container.remove_syscalls(&["mkdir", "mkdirat"]);
        container.profile["on_violation"] = json!(mode);
        let result = container.shell(script);
        let words = result.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(words, expected, "{mode}: {}", result.stderr);
        let logged = match mode {
            "deny" => "seccomp: denied: syscall mkdir",
            "log" => "seccomp: allowed, but not in the profile: syscall mkdir",
            _ => "seccomp: killed: syscall mkdir",
        };
        assert!(result.stderr.contains(logged), "{mode}: {}", result.stderr);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn seccomp_blocks_other_syscall_interfaces() {
    for abi in ["i386", "x32"] {
        let mut container = Container::new(&format!("abi-{abi}"));
        container.with_programs();
        let result = container.run(&[&format!("/opt/abi-{abi}")]);
        assert_eq!((result.code, result.stdout.as_str()), (128 + libc::SIGSYS, ""), "{abi}");
    }
}

// ---- eBPF ------------------------------------------------------------------

const SOCKET_SYSCALLS: [&str; 10] = [
    "socket", "connect", "bind", "listen", "sendto", "sendmsg", "sendmmsg", "setsockopt",
    "socketpair", "recvfrom",
];

/// Whether nothing is waiting to be received.
fn is_untouched<T>(result: io::Result<T>) -> bool {
    matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn network_rules_cannot_be_bypassed() {
    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Free again once it is dropped.
    let bindable = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let id = std::process::id();
    let names = [format!("sietch-test-s{id}"), format!("sietch-test-d{id}")];
    let [stream, datagram] = names.each_ref().map(|n| SocketAddr::from_abstract_name(n).unwrap());
    let stream = UnixListener::bind_addr(&stream).unwrap();
    let datagram = UnixDatagram::bind_addr(&datagram).unwrap();
    other.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    stream.set_nonblocking(true).unwrap();
    datagram.set_nonblocking(true).unwrap();

    let mut container = Container::new("network");
    let ports =
        [allowed.local_addr(), other.local_addr(), udp.local_addr()].map(|a| a.unwrap().port());
    container.with_programs().add("/seccomp/syscalls", json!(SOCKET_SYSCALLS));
    container.profile["network"]["mode"] = json!("host");
    container.add("/network/connect", json!([{ "address": "127.0.0.1", "port": ports[0] }]));
    container.add("/network/bind", json!([{ "address": "127.0.0.1", "port": bindable }]));

    let ports = [ports[0], ports[1], ports[2], bindable].map(|port| port.to_string());
    let mut program = vec!["/opt/net"];
    program.extend(ports.iter().chain(&names).map(String::as_str));
    let result = container.run(&program);
    assert_eq!(result.code, 0, "{}\n{}", result.stdout, result.stderr);
    assert_eq!(result.stdout.lines().filter(|l| l.starts_with("PASS")).count(), 32);

    // What the host saw has to agree with that.
    assert!(allowed.accept().is_ok());
    assert!(is_untouched(other.accept()));
    assert!(is_untouched(udp.recv(&mut [0])));
    assert!(is_untouched(stream.accept()));
    assert!(is_untouched(datagram.recv(&mut [0])));
}

/// Without eBPF and seccomp in the way, so that only the namespace can stop it.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn network_mode_none_is_separate_from_the_host() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let name = format!("sietch-test-n{}", std::process::id());
    let unix = UnixListener::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
    udp.set_nonblocking(true).unwrap();
    let ports = [tcp.local_addr(), udp.local_addr()].map(|a| a.unwrap().port().to_string());
    let program = ["/opt/reach", &ports[0], &ports[1], &name];

    let mut container = Container::new("netns");
    container.with_programs().profile["on_violation"] = json!("log");
    // It has to be the default.
    container.profile["network"].as_object_mut().unwrap().remove("mode");
    let result = container.run(&program);
    assert_eq!(result.stdout.trim(), "reached 0", "{}", result.stderr);
    assert!(is_untouched(udp.recv(&mut [0])));

    let interfaces = container.shell("tail -n +3 /proc/net/dev | cut -d: -f1; ip -o addr");
    assert!(interfaces.stdout.trim_start().starts_with("lo\n"), "{}", interfaces.stdout);
    assert_eq!(interfaces.stdout.matches("inet ").count(), 1, "{}", interfaces.stdout);
    assert!(interfaces.stdout.contains("127.0.0.1/8"), "{}", interfaces.stdout);

    // The same program does reach the host with the other mode.
    let options = ["--network", "host"];
    let result = finish(container.command("run", &options, &program).spawn().unwrap());
    assert_eq!(result.stdout.trim(), "reached 2", "{}", result.stderr);
    assert!(udp.recv(&mut [0]).is_ok());
    drop(unix);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn network_mode_none_has_a_working_loopback() {
    let script = "nc -l -s 127.0.0.1 -p 5000 > /tmp/out & sleep 1; \
                  echo hello | nc -w 2 127.0.0.1 5000; sleep 1; cat /tmp/out; kill %1";
    let mut container = Container::new("loopback");
    container.add("/seccomp/syscalls", json!(SOCKET_SYSCALLS));
    container.add("/seccomp/syscalls", json!(SERVER_SYSCALLS));
    let refused = container.shell(script);
    assert!(!refused.stdout.contains("hello"), "{}", refused.stderr);

    let rule = json!([{ "address": "127.0.0.1", "port": 5000 }]);
    container.add("/network/connect", rule.clone()).add("/network/bind", rule);
    // The client binds to any free port before it connects.
    container.add("/network/bind", json!([{ "address": "0.0.0.0" }]));
    let result = container.shell(script);
    assert_eq!(result.stdout.trim(), "hello", "{}", result.stderr);
}

const SERVER_SYSCALLS: [&str; 7] =
    ["accept", "accept4", "shutdown", "getsockname", "getpeername", "alarm", "setitimer"];

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn seccomp_checks_arguments() {
    let mut container = Container::new("arguments");
    container.with_programs();
    let refused = "mount EPERM\ncgroup EPERM\nuts EPERM\nipc EPERM\nuser EPERM\npid EPERM\n\
                   net EPERM\nall EPERM\nclone3 ENOSYS\nsti EPERM\nsti64 EPERM\nlinux EPERM\n\
                   setd EPERM\nsize ENOTTY\nthread worked\n";
    let result = container.run(&["/opt/args"]);
    assert_eq!(result.stdout, refused, "{}", result.stderr);
    assert!(result.stderr.contains("seccomp: denied: syscall ioctl"), "{}", result.stderr);
    assert!(!result.stderr.contains("clone3"), "{}", result.stderr);

    // A dry run sees clone3 being used, and never clone.
    container.remove_syscalls(&["clone", "clone3"]);
    container.add("/seccomp/syscalls", json!(["clone3"]));
    assert_eq!(container.run(&["/opt/args"]).stdout, refused);

    container.profile["on_violation"] = json!("kill");
    assert_eq!(container.run(&["/opt/args"]).code, 128 + libc::SIGSYS);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn proc_hides_the_host() {
    let container = Container::new("proc");
    let result = container.shell(
        "cd /proc; for f in *; do case $f in [0-9]*) ;; *) \
         if [ -d $f ]; then ls $f; else head -c 1 $f; fi >/dev/null 2>&1 && echo $f;; esac; done",
    );
    let visible: Vec<&str> = result.stdout.lines().collect();
    let expected = [
        "cgroups", "cpuinfo", "filesystems", "loadavg", "meminfo", "mounts", "net", "self",
        "stat", "sys", "thread-self", "uptime", "version",
    ];
    assert_eq!(visible, expected, "{}", result.stderr);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn blocks_writable_and_executable_memory() {
    let mut container = Container::new("memory");
    container.with_programs().add("/seccomp/syscalls", json!(["memfd_create"]));
    let library = format!("{PROJECT}/target/test-programs");
    container.add(
        "/mounts",
        json!([
            { "type": "tmpfs", "target": "/run", "size": "1M", "read_only": false, "noexec": false },
            { "type": "bind", "source": library, "target": "/mnt", "noexec": false }
        ]),
    );
    container.add("/filesystem/read", json!(["/run/**", "/mnt/**"]));
    // Too broad, but the library has an exec rule.
    container.add("/filesystem/write", json!(["/run/**", "/mnt/**"]));
    container.add("/filesystem/exec", json!(["/mnt/**"]));
    let result = container.run(&["/opt/memory"]);
    let blocked = "both EPERM\ndata worked\ndata-to-code EPERM\ndata-to-both EPERM\n\
                   read-only worked\nread-only-to-code EPERM\ncode worked\n\
                   code-to-both EPERM\nfile EPERM\nwritten file EPERM\n\
                   deleted file EPERM\nlibrary worked\n";
    assert_eq!(result.stdout, blocked, "{}", result.stderr);
    let logged = "ebpf: denied: memory that is writable and executable (pid ";
    assert!(result.stderr.contains(logged), "{}", result.stderr);
    assert!(result.stderr.contains("executable, from /run/code (pid "), "{}", result.stderr);

    container.profile["allow_write_exec_memory"] = json!(true);
    let result = container.run(&["/opt/memory"]);
    assert_eq!((result.stdout.matches("worked").count(), result.stderr.as_str()), (12, ""));

    // A dry run finds out whether it is needed.
    container.profile["allow_write_exec_memory"] = json!(false);
    container.learn(&["/opt/memory"]);
    assert_eq!(container.profile["allow_write_exec_memory"], json!(true));
    assert_eq!(container.run(&[]).stdout.matches("worked").count(), 12);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn violations_cannot_flood_the_log() {
    let mut container = Container::new("flood");
    let script = "i=0; while [ $i -lt 250 ]; do cat /srv; i=$((i+1)); done 2>/dev/null; \
                  mkdir -p /srv/x 2>/dev/null; echo done";
    let count = |container: &Container| {
        let result = container.shell(script);
        assert_eq!(result.stdout, "done\n", "{}", result.stderr);
        (result.stderr.lines().count(), result.stderr)
    };
    container.profile["log_limit"] = json!(20);
    let (lines, log) = count(&container);
    assert!(lines <= 60, "{lines}: {log}");
    assert_eq!(log.matches("read /srv (pid").count() % 5, 0, "{log}");
    assert!(log.contains("ebpf: denied: read /srv: ") && log.contains(" more times"), "{log}");

    container.profile["log_limit"] = json!(0);
    assert!(count(&container).0 >= 250);
}

fn status_field(pid: &str, field: &str) -> String {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix(&format!("{field}:")));
    line.unwrap().split_whitespace().next().unwrap().to_string()
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn sietch_gives_up_its_own_privileges() {
    let container = Container::new("own-privileges");
    let running = container.start("run", &[], &["/bin/sleep", "7011"]);
    let main = running.0.as_ref().unwrap().id().to_string();
    let children = fs::read_to_string(format!("/proc/{main}/task/{main}/children")).unwrap();
    let is_worker = |pid: &&str| {
        fs::read_to_string(format!("/proc/{pid}/comm")).unwrap() == "sietch-out\n"
    };
    let worker = children.split_whitespace().find(is_worker).unwrap();

    // CAP_DAC_OVERRIDE and CAP_KILL.
    for set in ["CapEff", "CapPrm", "CapBnd"] {
        assert_eq!(status_field(&main, set), "0000000000000022", "{set}");
        assert_eq!(status_field(worker, set), "0000000000000000", "{set}");
    }
    for (field, value) in [("NoNewPrivs", "1"), ("Seccomp", "2"), ("Groups", "")] {
        let status = fs::read_to_string(format!("/proc/{worker}/status")).unwrap();
        let line = status.lines().find(|line| line.starts_with(field)).unwrap();
        assert_eq!(line.split(':').nth(1).unwrap().trim(), value, "{field}");
    }
    let program = run_ok("pgrep", &["-f", "^/bin/sleep 7011"]);
    let users = [worker, program.trim(), &main].map(|pid| status_field(pid, "Uid"));
    assert_eq!(users[2], "0");
    assert!(users[0] != "0" && users[0] != users[1], "{users:?}");

    // It can read violations, but has none of the maps with rules.
    let open: Vec<String> = fs::read_dir(format!("/proc/{worker}/fd"))
        .unwrap()
        .map(|fd| fs::read_link(fd.unwrap().path()).unwrap().display().to_string())
        .collect();
    let bpf = open.iter().filter(|target| target.contains("bpf")).count();
    assert_eq!(bpf, 1, "{open:?}");
    let maps = fs::read_to_string(format!("/proc/{worker}/maps")).unwrap();
    let mapped: HashSet<&str> = maps
        .lines()
        .filter(|line| line.contains("bpf"))
        .map(|line| line.split_whitespace().nth(4).unwrap())
        .collect();
    assert!(mapped.len() <= 1, "{maps}");

    // Nothing runs without a log.
    run_ok("kill", &["-KILL", worker]);
    let result = running.finish();
    assert_eq!(result.code, 137);
    assert!(result.stderr.contains("so the container stops"), "{}", result.stderr);
    assert!(!is_running("/bin/sleep 7011"));
    assert!(!container.cgroup().exists());
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn logs_to_the_journal() {
    let container = Container::new("journal");
    let script = "cat /srv; cat /srv; echo done";
    let options = ["--log-to", "journal"];
    let output = container.command("run", &options, &["/bin/sh", "-c", script]).output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    if !Path::new("/run/systemd/journal/socket").exists() {
        assert!(stderr.contains("ebpf: denied: read /srv"), "{stderr}");
        return;
    }
    // Only what the program printed itself.
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "done\n");
    assert!(!stderr.contains("sietch"), "{stderr}");

    // On a terminal, it says where to look.
    let command = container.command("run", &options, &["/bin/cat", "/srv"]);
    let words: Vec<_> = [command.get_program()].into_iter().chain(command.get_args()).collect();
    let line: Vec<_> = words.iter().map(|word| word.to_str().unwrap()).collect();
    let shown = in_terminal(&line.join(" "), &[]);
    let id = shown.split("see: journalctl SIETCH_ID=").nth(1).expect(&shown);
    let id = id.split_whitespace().next().unwrap();

    run_ok("journalctl", &["--sync"]);
    let filter = ["SIETCH_NAME=test-journal", "--since=-1min", "-o", "json"];
    let entries: Vec<Value> = run_ok("journalctl", &filter)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let denied = |entry: &&Value| {
        entry["MESSAGE"].as_str().unwrap().starts_with("ebpf: denied: read /srv (pid ")
    };
    let entry = entries.iter().find(denied).unwrap();
    assert!(entries.iter().filter(denied).count() >= 3, "{entries:?}");
    assert_eq!(entry["PRIORITY"], "4");
    assert_eq!(entry["SYSLOG_IDENTIFIER"], "sietch");
    assert_ne!(entry["_UID"], "0");

    // Only that one run, from both processes, from start to stop.
    let filter = [&format!("SIETCH_ID={id}"), "-o", "cat"];
    let run = run_ok("journalctl", &filter);
    let lines: Vec<&str> = run.lines().collect();
    assert_eq!(lines.len(), 3, "{run}");
    assert_eq!(lines[0], format!("started test-journal as {id}"));
    assert!(lines[1].starts_with("ebpf: denied: read /srv"), "{run}");
    assert_eq!(lines[2], "test-journal stopped with exit code 1");
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn quiet_keeps_warnings_off_the_terminal() {
    let mut container = Container::new("quiet");
    container.profile["on_violation"] = json!("log");
    let warning = "warning: on_violation is 'log'";
    let run = |options: &[&str], program: &[&str]| {
        finish(container.command("run", options, program).spawn().unwrap()).stderr
    };
    let program = ["/bin/cat", "/etc/passwd"];
    assert!(run(&[], &program).contains(warning));
    assert_eq!(run(&["--quiet"], &program), "");
    // Errors still show.
    assert!(run(&["-q"], &["/missing"]).contains("/missing"));

    if !Path::new("/run/systemd/journal/socket").exists() {
        return;
    }
    // In a terminal, not even the hint about violations.
    let options = ["--quiet", "--log-to", "journal"];
    let command = container.command("run", &options, &["/bin/cat", "/srv"]);
    let words: Vec<_> = [command.get_program()].into_iter().chain(command.get_args()).collect();
    let line: Vec<_> = words.iter().map(|word| word.to_str().unwrap()).collect();
    let shown = in_terminal(&line.join(" "), &[]);
    assert!(!shown.contains("sietch: "), "{shown}");

    run_ok("journalctl", &["--sync"]);
    let filter = ["SIETCH_NAME=test-quiet", "--since=-1min", "-o", "cat"];
    let logged = run_ok("journalctl", &filter);
    // Once per run, as an earlier test run may show up as well.
    let runs = logged.matches("started test-quiet as").count();
    assert!(runs > 0, "{logged}");
    assert_eq!(logged.matches(warning).count(), runs, "{logged}");
    assert!(logged.contains("ebpf: allowed, but not in the profile: read /srv"), "{logged}");
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn starts_in_another_directory() {
    let container = Container::new("workdir"); // HOME is /tmp
    let run = |dir: &str| {
        finish(container.command("run", &["-w", dir], &["/bin/pwd"]).spawn().unwrap())
    };
    for (dir, shown) in [("/etc", "/etc\n"), ("~", "/tmp\n")] {
        let result = run(dir);
        assert_eq!(result.stdout, shown, "{}", result.stderr);
    }
    for (dir, problem) in [("etc", "must be an absolute path"), ("/missing", "cannot start in /missing")] {
        let result = run(dir);
        assert_eq!(result.code, 125);
        assert!(result.stderr.contains(problem), "{}", result.stderr);
    }
}

/// Turns off the eBPF programs of a running container, as if they had a bug.
fn switch_off_ebpf(main: u32) {
    let ids: HashSet<u32> = fs::read_dir(format!("/proc/{main}/fdinfo"))
        .unwrap()
        .filter_map(|entry| {
            let info = fs::read_to_string(entry.unwrap().path()).ok()?;
            info.lines().find_map(|line| line.strip_prefix("map_id:")?.trim().parse().ok())
        })
        .collect();
    let state = ids
        .into_iter()
        .map(|id| MapHandle::from_map_id(id).unwrap())
        .find(|map| map.name().to_string_lossy().ends_with(".bss"))
        .unwrap();
    let key = 0u32.to_ne_bytes();
    let mut value = state.lookup(&key, MapFlags::ANY).unwrap().unwrap();
    value[..4].fill(0);
    state.update(&key, &value, MapFlags::ANY).unwrap();
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn landlock_holds_without_ebpf() {
    // Tries to read, write and execute what has no rule, then what has one.
    let script = "while :; do cat /etc/issue; echo x > /dev/shm/x; /opt/args; \
                  echo allowed > /tmp/x && cat /tmp/x; mv /tmp/x /tmp/y; sleep 0.1; done";
    let run = |landlock: &str| {
        let mut container = Container::new(&format!("landlock-{landlock}"));
        container.profile["landlock"] = json!(landlock);
        container.with_programs();
        for list in ["read", "write", "exec"] {
            let rules = container.profile["filesystem"][list].as_array_mut().unwrap();
            rules.retain(|rule| {
                let rule = rule.as_str().unwrap();
                !["/opt", "/etc", "/dev/shm"].iter().any(|start| rule.starts_with(start))
            });
        }
        let running = container.start("run", &[], &["/bin/sh", "-c", script]);
        sleep(Duration::from_millis(500));
        switch_off_ebpf(running.0.as_ref().unwrap().id());
        sleep(Duration::from_millis(500));
        running.signal(libc::SIGTERM);
        running.finish()
    };
    let result = run("required");
    let log = &result.stderr;
    // First eBPF, which logs it, and then Landlock with an error of its own.
    assert!(log.contains("ebpf: denied: read /etc/issue"), "{log}");
    for what in ["/etc/issue", "/dev/shm/x", "/opt/args"] {
        for error in ["Operation not permitted", "Permission denied"] {
            let refused = |line: &str| line.contains(what) && line.contains(error);
            assert!(log.lines().any(refused), "{what}: {error}: {log}");
        }
    }
    assert!(result.stdout.lines().all(|line| line == "allowed"), "{}", result.stdout);

    // Only to be sure that eBPF was really off.
    assert!(run("off").stdout.contains("Welcome"));
}

fn run_ok(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// `script` stands in for the user's terminal.
fn in_terminal(command: &str, input: &[(&str, &str)]) -> String {
    let mut script = Command::new("script")
        .args(["-qfec", &format!("stty rows 31 cols 97; {command}"), "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = script.stdin.take().unwrap();
    let mut stdout = script.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok(length @ 1..) = stdout.read(&mut buffer) {
            let _ = sender.send(String::from_utf8_lossy(&buffer[..length]).into_owned());
        }
    });
    let mut output = String::new();
    // Type each text once its prompt is there.
    for (prompt, text) in input {
        while !output.contains(prompt) {
            match receiver.recv_timeout(Duration::from_secs(20)) {
                Ok(more) => output += &more,
                Err(e) => {
                    let _ = script.kill();
                    panic!("no {prompt:?}: {e}: {output:?}");
                }
            }
        }
        stdin.write_all(text.as_bytes()).unwrap();
    }
    while let Ok(more) = receiver.recv_timeout(Duration::from_secs(20)) {
        output += &more;
    }
    let _ = script.kill();
    script.wait().unwrap();
    // The terminal shows this for Ctrl-C, before or after what the program prints
    // because of it.
    output.replace("^C", "")
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn has_its_own_terminal() {
    let container = Container::new("terminal");
    let run = format!("{SIETCH} run --config {}", container.profile_path().display());
    let word = |output: &str, key: &str| -> String {
        let found = output.lines().find_map(|line| line.trim_end().strip_prefix(key));
        found.unwrap_or_else(|| panic!("no {key}: {output:?}")).to_string()
    };

    // Typing, the size, Ctrl-C, violations and the exit code all get through.
    let inside = "echo in=$(readlink /proc/self/fd/0); echo size=$(stty size); echo go; \
                  read line; echo got=$line; mkdir /x 2>/dev/null; ls /root 2>/dev/null; \
                  trap \"echo trapped; exit 9\" INT; echo wait; while :; do sleep 0.1; done";
    let output = in_terminal(
        &format!("echo out=$(tty); stty -g; {run} -- /bin/sh -c '{inside}'; echo code=$?; stty -g"),
        &[("go", "hello\n"), ("wait", "\x03")],
    );
    assert!(word(&output, "in=").starts_with("/dev/pts/"), "{output}");
    assert_ne!(word(&output, "in="), word(&output, "out="));
    assert_eq!(word(&output, "size="), "31 97");
    assert_eq!(word(&output, "got="), "hello");
    assert!(output.contains("trapped"), "{output}");
    assert_eq!(word(&output, "code="), "9");
    let settings: Vec<&str> = output.lines().filter(|l| l.matches(':').count() > 10).collect();
    assert_eq!(settings.len(), 2, "{output}");
    assert_eq!(settings[0], settings[1], "the terminal was not restored");

    // Only the output is a terminal, and Ctrl-C still works. It reaches the shell
    // around it as well, and dash would quit without the trap.
    let output = in_terminal(
        &format!("trap : INT; echo piped | {run} -- /bin/sh -c 'cat; test -t 1 && echo out; sleep 60'; \
                  echo code=$?"),
        &[("out", "\x03")],
    );
    assert!(output.contains("piped"), "{output}");
    assert!(output.contains("code=130"), "{output}");

    // Without any streams, /dev/tty must not lead to the user's terminal.
    let output = in_terminal(
        &format!("{run} -- /bin/sh -c 'echo leaked > /dev/tty' </dev/null 2>&1 | cat; echo done"),
        &[],
    );
    assert!(!output.contains("leaked"), "{output}");
    assert!(output.contains("done"), "{output}");
}

/// The connect rules allow more here, so only the firewall can refuse things.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn firewall_checks_packets() {
    let listen = |address: &str| {
        let listener = TcpListener::bind((address, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    };
    let (allowed, allowed_port) = listen("127.0.0.1");
    let (other, other_port) = listen("127.0.0.1");
    let (denied, denied_port) = listen("127.0.0.9");
    let (any, any_port) = listen("127.0.0.3");
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let udp_port = udp.local_addr().unwrap().port();

    let mut container = Container::new("firewall");
    container.with_programs().add("/seccomp/syscalls", json!(SOCKET_SYSCALLS));
    container.profile["network"] = json!({
        "mode": "host",
        "connect": [{ "address": "127.0.0.0/8" }],
        "egress": {
            "allow": [
                { "address": "127.0.0.1", "port": allowed_port },
                { "address": "127.0.0.1", "port": udp_port, "protocol": "tcp" },
                { "address": "127.0.0.3" },
                { "address": "127.0.0.9" }
            ],
            "deny": ["127.0.0.8/29"]
        }
    });
    let ports = [allowed_port, other_port, udp_port, denied_port, any_port].map(|port| port.to_string());
    let mut program = vec!["/opt/firewall"];
    program.extend(ports.iter().map(String::as_str));
    let result = container.run(&program);
    let expected = "allowed 1\nother 0\nany port 1\noptions 0\ndenied 0\nudp 0\n";
    assert_eq!(result.stdout, expected, "{}", result.stderr);
    let logged = format!("firewall: denied: tcp packet to 127.0.0.1:{other_port}");
    assert!(result.stderr.contains(&logged), "{}", result.stderr);
    for listener in [allowed, any] {
        assert!(listener.accept().is_ok());
        assert!(is_untouched(listener.accept()));
    }
    assert!(is_untouched(other.accept()));
    assert!(is_untouched(denied.accept()));
    assert!(is_untouched(udp.recv(&mut [0])));

    // Without rules of its own, the firewall follows the connect rules.
    container.profile["network"]["egress"] = json!({});
    let result = container.run(&program);
    assert!(result.stdout.contains("other 1") && result.stdout.contains("udp 1"));
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn reloads_network_rules() {
    let listen = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    };
    let (first, first_port) = listen();
    let (second, second_port) = listen();
    let server_port = listen().1;
    let mut container = Container::new("reload");
    container.with_programs().add("/seccomp/syscalls", json!(SOCKET_SYSCALLS));
    container.add("/seccomp/syscalls", json!(SERVER_SYSCALLS));
    container.profile["network"] = json!({ "mode": "host" });
    let script = format!(
        "while :; do nc -w 1 127.0.0.1 {first_port} </dev/null; \
         nc -w 1 127.0.0.1 {second_port} </dev/null; sleep 0.1; done 2>/dev/null & \
         while :; do /opt/serve {server_port}; sleep 0.1; done"
    );
    let child = container.start("run", &[], &["/bin/sh", "-c", &script]);

    // init has the same name, so `pkill -x sietch` reaches it too.
    let id = child.0.as_ref().unwrap().id();
    let init = fs::read_to_string(format!("/proc/{id}/task/{id}/children")).unwrap();
    let reload = |network: Value, container: &mut Container| {
        container.profile["network"] = network;
        container.profile_path();
        for process in init.split_whitespace() {
            // SAFETY: init lives as long as sietch, which was not waited for.
            assert_eq!(unsafe { libc::kill(process.parse().unwrap(), libc::SIGUSR1) }, 0);
        }
        child.signal(libc::SIGUSR1);
        sleep(Duration::from_millis(500));
        // What was already on its way.
        while first.accept().is_ok() || second.accept().is_ok() {}
    };
    let arrives = |listener: &TcpListener| {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) {
            if listener.accept().is_ok() {
                return true;
            }
            sleep(Duration::from_millis(20));
        }
        false
    };
    let answers = || {
        let address = ([127, 0, 0, 1], server_port).into();
        let Ok(mut client) = TcpStream::connect_timeout(&address, Duration::from_secs(1)) else {
            return false;
        };
        client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        client.read(&mut [0; 16]).is_ok_and(|length| length > 0)
    };
    assert!(!arrives(&first) && !answers());

    let rules = |port: u16| json!([{ "address": "127.0.0.1", "port": port }]);
    let any_port = json!([{ "address": "0.0.0.0" }]);
    let network = json!({ "mode": "host", "connect": rules(first_port), "bind": any_port });
    reload(network, &mut container);
    assert!(arrives(&first) && !arrives(&second));
    wait_until("the server to answer", answers);

    // A connection that is open keeps working until its rule goes.
    let network = json!({ "mode": "host", "connect": rules(second_port), "bind": any_port });
    reload(network.clone(), &mut container);
    assert!(arrives(&second) && !arrives(&first) && answers());

    // Mistakes change nothing.
    reload(json!({ "mode": "host", "connect": "everything" }), &mut container);
    reload(json!({ "mode": "none" }), &mut container);
    assert!(arrives(&second) && answers());

    let mut denied = network;
    denied["egress"] = json!({ "deny": ["127.0.0.0/8"] });
    reload(denied, &mut container);
    assert!(!arrives(&second) && !answers());

    // The server still listens, but may not answer anyone anymore.
    container.profile["hostname"] = json!("other");
    let network = json!({ "mode": "host", "connect": rules(second_port) });
    reload(network, &mut container);
    assert!(!answers());

    child.signal(libc::SIGTERM);
    let result = child.finish();
    let logged: Vec<&str> = result
        .stderr
        .lines()
        .filter(|line| line.contains("reload") || line.contains("restart"))
        .map(|line| line.strip_prefix("sietch: ").unwrap())
        .collect();
    assert_eq!(logged.len(), 7, "{logged:#?}");
    assert_eq!(logged[..2], ["reloaded the network rules"; 2]);
    assert!(logged[2].starts_with("cannot reload the network rules: "), "{}", logged[2]);
    assert!(logged[3].contains("changing the network mode needs a restart"), "{}", logged[3]);
    assert_eq!(logged[4..6], ["reloaded the network rules"; 2]);
    assert_eq!(logged[6], "warning: these changes need a restart: hostname");
}

/// A server has to be able to answer without any rules to connect.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn firewall_lets_servers_answer() {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut container = Container::new("server");
    container.with_programs().add("/seccomp/syscalls", json!(SOCKET_SYSCALLS));
    container.add("/seccomp/syscalls", json!(SERVER_SYSCALLS));
    container.profile["network"] =
        json!({ "mode": "host", "bind": [{ "address": "0.0.0.0", "port": port }] });

    let child = container.start("run", &[], &["/opt/serve", &port.to_string()]);
    let mut answer = String::new();
    wait_until("the server to listen", || TcpStream::connect(("127.0.0.1", port)).is_ok());
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.read_to_string(&mut answer).unwrap();
    child.signal(libc::SIGTERM);
    child.finish();
    assert_eq!(answer, "127.0.0.1\n");
}

/// Run a program in a named network namespace. Unlike `ip netns exec`, this
/// keeps /sys, which sietch needs.
fn in_network(name: &str, program: &str) -> Command {
    let mut command = Command::new("nsenter");
    command.arg(format!("--net=/run/netns/{name}")).arg(program);
    command
}

fn output_in(network: &str, program: &str, args: &[&str]) -> String {
    let output = in_network(network, program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// Two connected network namespaces: one stands in for the host, so that the
/// firewall of the real one is not involved, and one for the internet.
struct Internet {
    host: String,
    outside: String,
    servers: Vec<Child>,
}

impl Internet {
    const HOST: &'static str = "192.0.2.1";
    const SERVER: &'static str = "192.0.2.2";

    fn new() -> Self {
        let id = std::process::id();
        let (host, outside) = (format!("cmtest-host-{id}"), format!("cmtest-outside-{id}"));
        let mut internet = Self { host: host.clone(), outside: outside.clone(), servers: vec![] };
        let ip = |args: &[&str]| {
            assert!(Command::new("ip").args(args).status().unwrap().success(), "ip {args:?}");
        };
        ip(&["netns", "add", &host]);
        ip(&["netns", "add", &outside]);
        let peer = ["peer", "name", "up0", "netns", &outside];
        ip(&[&["-n", &host, "link", "add", "up0", "type", "veth"], &peer[..]].concat());
        for (name, address) in [(&host, Self::HOST), (&outside, Self::SERVER)] {
            ip(&["-n", name, "address", "add", &format!("{address}/30"), "dev", "up0"]);
            ip(&["-n", name, "link", "set", "up0", "up"]);
            ip(&["-n", name, "link", "set", "lo", "up"]);
        }
        output_in(&host, "sysctl", &["-w", "net.ipv4.ip_forward=1"]);
        for (name, port) in [(&outside, "8001"), (&outside, "8002"), (&outside, "443"), (&host, "8003")] {
            let serve = format!("{PROJECT}/target/test-programs/serve");
            internet.servers.push(in_network(name, &serve).arg(port).spawn().unwrap());
            wait_until("a server", || output_in(name, "ss", &["-ltn"]).contains(&format!(":{port} ")));
        }
        internet
    }

    fn container(&self, name: &str) -> Container {
        let mut container = Container::new(name);
        container.host = Some(self.host.clone());
        container.add("/seccomp/syscalls", json!(SOCKET_SYSCALLS));
        container.add("/seccomp/syscalls", json!(SERVER_SYSCALLS));
        container.profile["network"] = json!({
            "mode": "nat",
            "connect": [{ "address": Self::SERVER, "port": 8001 }],
            // nc binds to any free port before it connects.
            "bind": [{ "address": "0.0.0.0" }]
        });
        container
    }

    fn tables(&self) -> String {
        output_in(&self.host, "nft", &["list", "tables"])
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        for server in &mut self.servers {
            let _ = server.kill();
            let _ = server.wait();
        }
        for name in [&self.host, &self.outside] {
            let _ = Command::new("ip").args(["netns", "delete", name]).status();
        }
    }
}

fn fetch(ip: &str, port: u16) -> String {
    format!("nc -w 2 {ip} {port} < /dev/null; echo $?")
}

/// All of NAT mode in one test, as it needs the same network.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn nat_leads_outside_and_nowhere_else() {
    let internet = Internet::new();

    // Outside, it shows up as the host.
    let mut container = internet.container("nat");
    container.profile["network"]["dns"] = json!(["192.0.2.53"]);
    let reached = format!("{}\n0\n", Internet::HOST);
    let result = container.shell(&fetch(Internet::SERVER, 8001));
    assert_eq!((result.stdout.as_str(), result.stderr.as_str()), (reached.as_str(), ""));
    let result = container.shell(&fetch(Internet::SERVER, 8002));
    assert_eq!(result.stdout, "1\n", "{}", result.stderr);
    assert_eq!(container.shell("cat /etc/resolv.conf").stdout, "nameserver 192.0.2.53\n");
    assert_eq!(internet.tables(), "", "the container's table is still there");

    // The example allows web servers only, and no private networks.
    let mut example =
        Container::from_example("nat-example", "examples/alpine-web.json", "rootfs/test");
    example.host = Some(internet.host.clone());
    let script = format!("{}; {}", fetch(Internet::SERVER, 443), fetch(Internet::SERVER, 8001));
    let result = example.shell(&script);
    assert_eq!(result.stdout, format!("{reached}1\n"), "{}", result.stderr);
    let result = example.shell(&fetch("10.1.2.3", 443));
    assert_eq!(result.stdout, "1\n");
    let logged = "firewall: denied: tcp packet to 10.1.2.3:443";
    assert!(result.stderr.contains(logged), "{}", result.stderr);

    // The Ubuntu example has the same rules.
    let mut example =
        Container::from_example("nat-ubuntu", "examples/ubuntu-web.json", "rootfs/test-ubuntu");
    example.host = Some(internet.host.clone());
    let bash = |script: &str| example.run(&["/usr/bin/bash", "-c", script]);
    let connect = |ip: &str, port: u16| format!("exec 3<>/dev/tcp/{ip}/{port} && cat <&3");
    let result = bash(&format!("cat /etc/resolv.conf; {}", connect(Internet::SERVER, 443)));
    let expected = format!("nameserver 9.9.9.9\n{}\n", Internet::HOST);
    assert_eq!((result.stdout.as_str(), result.stderr.as_str()), (expected.as_str(), ""));
    let result = bash(&connect(Internet::SERVER, 8001));
    assert!(result.stderr.contains("ebpf: denied: connect"), "{}", result.stderr);
    let result = bash(&format!("({}) & sleep 1; kill $!", connect("10.1.2.3", 443)));
    assert!(result.stderr.contains(logged), "{}", result.stderr);

    // Not the host, even if nothing in the container forbids it.
    container.profile["on_violation"] = json!("log");
    assert_eq!(container.shell(&fetch(Internet::HOST, 8003)).stdout, "1\n");
    let gateway = "gateway=$(ip route | sed -n \"s/default via \\([0-9.]*\\).*/\\1/p\"); ";
    let script = format!("{gateway} echo $gateway; {}", fetch("$gateway", 8003));
    assert_eq!(container.shell(&script).stdout, "10.200.0.1\n1\n");

    // Nor another container. That one would answer if it could be reached.
    let mut server = internet.container("nat-server");
    server.with_programs().add("/network/connect", json!([{ "address": "10.200.0.0/16" }]));
    let running = server.start("run", &[], &["/opt/serve", "8004"]);
    wait_until("the server in the container", || {
        let attempt = in_network(&internet.host, "timeout")
            .args(["1", "bash", "-c", "read -r line < /dev/tcp/10.200.0.2/8004 && echo $line"])
            .output()
            .unwrap();
        attempt.stdout == b"10.200.0.1\n"
    });
    let script = format!("ip -o -4 addr show eth0 | grep -c 10.200.0.6; {}", fetch("10.200.0.2", 8004));
    assert_eq!(container.shell(&script).stdout, "1\n1\n");

    // A killed sietch leaves its table, which the next one removes.
    running.crash();
    wait_until("the program to die", || !is_running("/opt/serve\x008004"));
    assert_eq!(internet.tables(), "table inet sietch_cm0\n");
    wait_until("the interface to go", || {
        !output_in(&internet.host, "ip", &["-br", "link"]).contains("cm0")
    });
    assert_eq!(container.shell("true").code, 0);
    assert_eq!(internet.tables(), "");

    // A web server that others can reach through the host.
    let mut web =
        Container::from_example("nat-web", "examples/apache-php.json", "rootfs/test-apache-php");
    web.host = Some(internet.host.clone());
    web.profile["network"]["publish"] = json!([
        { "host_port": 80, "port": 8080 },
        { "host_address": Internet::HOST, "host_port": 81, "port": 8080 }
    ]);
    let running = Running(Some(web.command("run", &[], &[]).spawn().unwrap()));
    let get = |network: &str, url: &str| {
        let output = in_network(network, "curl").args(["-sm", "3", url]).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let public = format!("http://{}", Internet::HOST);
    wait_until("the web server", || get(&internet.host, "http://127.0.0.1").contains("PHP 8"));
    for (network, url) in [
        (&internet.outside, public.clone()),
        (&internet.outside, format!("{public}:81")),
        (&internet.host, public.clone()),
    ] {
        assert!(get(network, &url).contains("Hello from PHP 8"), "{url}");
        assert!(get(network, &format!("{url}/hello.html")).contains("Hello from Apache"), "{url}");
    }
    // Only that address, and not the port that it has in the container.
    assert_eq!(get(&internet.host, "http://127.0.0.1:81"), "");
    assert_eq!(get(&internet.outside, &format!("{public}:8080")), "");
    // Other containers do not get there, even without rules of their own.
    for (ip, port) in [(Internet::HOST, 80), ("10.200.0.2", 8080)] {
        assert_eq!(container.shell(&fetch(ip, port)).stdout, "1\n", "{ip}:{port}");
    }
    let taken = container.command("run", &["--publish", "80:1"], &["/bin/true"]).output().unwrap();
    let error = String::from_utf8(taken.stderr).unwrap();
    assert!(error.contains("cannot publish on 0.0.0.0:80 of the host"), "{error}");
    running.signal(libc::SIGTERM);
    let result = running.finish();
    // Clients keep their address, and the profile has all it needs.
    let request = format!("{} \"GET / HTTP/1.1\" 200", Internet::SERVER);
    assert!(result.stdout.contains(&request), "{}", result.stdout);
    assert!(!result.stderr.contains("denied"), "{}", result.stderr);
    assert_eq!(get(&internet.outside, &public), "");
    assert_eq!(internet.tables(), "");

    // UDP, from the command line.
    let options = ["--publish", "53:5000/udp"];
    let listener = ["/usr/bin/nc", "-u", "-l", "-p", "5000", "-w", "5"];
    let running = container.start("run", &options, &listener);
    // Started means that it runs, not that it listens already.
    sleep(Duration::from_millis(500));
    let send = format!("echo question > /dev/udp/{}/53", Internet::HOST);
    output_in(&internet.outside, "bash", &["-c", &send]);
    let result = running.finish();
    assert!(result.stdout.contains("question"), "{} {}", result.stdout, result.stderr);

    // A firewall that would get in the way is pointed out, until it does not.
    let nft = |rule: &str| {
        output_in(&internet.host, "nft", &rule.split(' ').collect::<Vec<_>>());
    };
    nft("add table inet filter");
    nft("add chain inet filter forward { type filter hook forward priority 0 ; policy drop ; }");
    nft("add rule inet filter forward ct state established accept");
    let blocked = container.shell(&fetch(Internet::SERVER, 8001));
    assert_eq!(blocked.stdout, "1\n");
    let advice = "nft insert rule inet filter forward iifname '\"cm*\"' accept";
    assert!(blocked.stderr.contains(advice), "{}", blocked.stderr);
    nft("insert rule inet filter forward iifname \"cm*\" accept");
    let result = container.shell(&fetch(Internet::SERVER, 8001));
    assert_eq!(result.stdout, reached, "{}", result.stderr);
    assert!(!result.stderr.contains("nft insert"), "{}", result.stderr);

    // A dry run through NAT gives a profile that works.
    let mut container = internet.container("nat-learn");
    container.without_rules().profile["network"] = json!({ "mode": "nat" });
    container.learn(&["/bin/sh", "-c", &fetch(Internet::SERVER, 8001)]);
    let result = container.run(&[]);
    assert_eq!((result.stdout.as_str(), result.stderr.as_str()), (reached.as_str(), ""));
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn file_rules_cannot_be_bypassed() {
    let mut container = Container::new("files");
    // /opt can be read and allows execution, but has no exec rule.
    let programs = format!("{PROJECT}/target/test-programs");
    container.add(
        "/mounts",
        json!([
            { "type": "tmpfs", "target": "/w", "read_only": false },
            { "type": "bind", "source": programs, "target": "/opt", "noexec": false }
        ]),
    );
    container.add("/filesystem/read", json!(["/w", "/w/ok/**", "/opt/**"]));
    container.add("/filesystem/write", json!(["/w/ok/**", "/w/wo/**"]));
    container.check(
        &[],
        &[
            (true, "mkdir /w/ok /w/wo"),
            (false, "echo x > /w/x"),
            (false, "mkdir /w/dir"),
            (true, "echo x > /w/ok/a && chmod 600 /w/ok/a && : > /w/ok/a"),
            (false, "mv /w/ok/a /w/a"),
            (true, "echo secret > /w/wo/s"),
            (false, "cat /w/wo/s"),
            (false, "mv /w/wo/s /w/ok/s"),
            (false, "ln /w/wo/s /w/ok/s"),
            (true, "ln -s /w/wo/s /w/ok/l"),
            (false, "cat /w/ok/l"),
            (false, "cat /w/ok/../wo/s"),
            (false, "cat /proc/self/root/w/wo/s"),
            (false, "cd /w/wo && cat /proc/self/cwd/s"),
            (true, "rm /w/ok/l"),
            (true, "test -x /opt/race"),
            (false, "/opt/race"),
            (true, "echo x | cat /proc/self/fd/0"),
            // Paths longer than a rule can be.
            (true, "d=/w/ok/$(printf %0200d 1)/$(printf %0200d 2); mkdir -p $d && echo x > $d/f"),
            (false, "d=/w/no/$(printf %0200d 1)/$(printf %0200d 2); mkdir -p $d"),
        ],
    );
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn moving_files_does_not_make_them_readable() {
    let mut container = Container::new("rename");
    container.with_programs();
    // Everything in /tmp can be written, but only /tmp/open can be read.
    let read = container.profile["filesystem"]["read"].as_array_mut().unwrap();
    read.retain(|rule| !rule.as_str().unwrap().starts_with("/tmp"));
    let readable = json!(["/tmp/listed", "/tmp/open/**", "/tmp/app/logs/**"]);
    container.add("/filesystem/read", readable);
    let result = container.run(&["/opt/rename"]);
    let expected = "move: EPERM, []\nexchange: EPERM, [public]\n\
                    exchange back: EPERM, [public]\ndirectory: EPERM, []\n\
                    exchange directories: EPERM, []\ndirectory above: EPERM, []\n\
                    allowed directory: moved, [public]\nallowed exchange: moved, [public]\n";
    assert_eq!(result.stdout, expected, "{}", result.stderr);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn reading_does_not_allow_truncating() {
    let mut container = Container::new("truncate");
    container.with_programs();
    let data = container.dir.join("data");
    fs::create_dir(&data).unwrap();
    // As root, map_owner is not possible. So make them writable for everyone.
    for name in ["read", "write"] {
        fs::write(data.join(name), "data").unwrap();
        fs::set_permissions(data.join(name), fs::Permissions::from_mode(0o666)).unwrap();
    }
    container.add(
        "/mounts",
        json!([{ "type": "bind", "source": data, "target": "/data", "read_only": false }]),
    );
    container.add("/filesystem/read", json!(["/data/**"]));
    // Landlock then allows it for the whole mount, so this is up to eBPF.
    container.add("/filesystem/write", json!(["/data/write"]));
    let program = ["/opt/truncate", "/data/read", "/data/write"];
    for landlock in ["auto", "off"] {
        fs::write(data.join("write"), "data").unwrap();
        container.profile["landlock"] = json!(landlock);
        let result = container.run(&program);
        let expected = "/data/read: EPERM\n/data/write: emptied\n";
        assert_eq!(result.stdout, expected, "{landlock}: {}", result.stderr);
        assert_eq!(fs::read(data.join("read")).unwrap(), b"data");
        assert_eq!(fs::read(data.join("write")).unwrap(), b"");
        let logged = "ebpf: denied: write /data/read (pid ";
        assert_eq!(result.stderr.matches(logged).count(), 1, "{}", result.stderr);
    }

    // A dry run notices that it needs more than reading.
    container.profile["filesystem"]["write"] = json!([]);
    container.learn(&program);
    let rules = container.profile["filesystem"]["write"].to_string();
    assert!(rules.contains("/data/read") && rules.contains("/data/write"), "{rules}");
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn udp_servers_can_answer() {
    let mut container = Container::new("udp");
    container.with_programs();
    container.add("/seccomp/syscalls", json!(["bind", "recvfrom", "sendto"]));
    // Returns the lengths of the answers as well.
    let talk = |container: &Container, subcommand: &str, options: &[&str], program: &[&str]| {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let running = container.start(subcommand, options, program);
        // Started means that it runs, not that it listens already.
        sleep(Duration::from_millis(500));
        client.send_to(b"question", format!("127.0.0.1:{}", program[1])).unwrap();
        let mut data = [0; 16];
        let answers: Vec<usize> = (0..2).map_while(|_| client.recv(&mut data).ok()).collect();
        (running.finish(), answers)
    };
    let free_port = || UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();

    let expected = "bind: worked\nother before: EPERM\nreceive: worked\nanswer: worked\n\
                    other after: EPERM\nfrom another port: EPERM\nconnect other: EPERM\n\
                    connect client: worked\nsend connected: worked\n";
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    let other_port = other.local_addr().unwrap().port().to_string();
    for (address, version) in [("0.0.0.0", None), ("::", Some("6"))] {
        let port = free_port();
        container.profile["network"] =
            json!({ "mode": "host", "bind": [{ "address": address, "port": port }] });
        let port = port.to_string();
        let mut program = vec!["/opt/udp", &port, &other_port];
        program.extend(version);
        let (result, answers) = talk(&container, "run", &[], &program);
        assert_eq!(result.stdout, expected, "{address}: {}", result.stderr);
        assert_eq!(answers, [6, 5]);
    }

    // A dry run does not make rules for the clients.
    container.profile["network"] = json!({ "mode": "host" });
    let output = container.dir.join("learned.json");
    let options = ["--output", output.to_str().unwrap()];
    let port = free_port().to_string();
    let (result, answers) = talk(&container, "dry-run", &options, &["/opt/udp", &port, "0"]);
    assert_eq!(answers, [6, 5], "{}", result.stderr);
    let learned: Value = serde_json::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
    assert_eq!(learned["network"]["connect"], json!([]));
    assert_eq!(learned["network"]["bind"][0]["port"].to_string(), port);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn rules_still_apply_to_replaced_files() {
    let mut container = Container::new("replaced");
    container.with_programs();
    let data = container.dir.join("data");
    fs::create_dir_all(data.join("all")).unwrap();
    container.add("/mounts", json!([{ "type": "bind", "source": data, "target": "/data" }]));
    container.add("/filesystem/read", json!(["/data/all/**", "/data/one"]));
    container.add("/filesystem/deny", json!(["/data/all/secret"]));
    let replaced = ["all/secret", "all/other", "one"];
    // The kernel shows replaced files with this at the end, but this one is not.
    let misleading = "one (deleted)";
    for name in replaced.into_iter().chain([misleading]) {
        fs::write(data.join(name), "old").unwrap();
    }
    let paths: Vec<String> =
        replaced.into_iter().chain([misleading]).map(|name| format!("/data/{name}")).collect();
    let mut program = vec!["/opt/replaced", "/data/go"];
    program.extend(paths.iter().map(String::as_str));

    let running = container.start("run", &[], &program);
    // Started means that it runs, not that it has the references already.
    sleep(Duration::from_millis(500));
    for name in replaced {
        fs::write(data.join("new"), "new").unwrap();
        fs::rename(data.join("new"), data.join(name)).unwrap();
    }
    fs::write(data.join("go"), "").unwrap();
    let result = running.finish();
    let expected = "/data/all/secret: EPERM\n/data/all/other: old\n/data/one: old\n\
                    /data/one (deleted): EPERM\n";
    assert_eq!(result.stdout, expected, "{}", result.stderr);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn setuid_files_cannot_be_made() {
    let mut container = Container::new("setid");
    container.with_programs().add("/seccomp/syscalls", json!(["mknod", "mknodat"]));
    let data = container.dir.join("data");
    fs::create_dir(&data).unwrap();
    // On the host, a setuid file of this user would run as them.
    chown(&data, Some(1000), Some(1000)).unwrap();
    container.add(
        "/mounts",
        json!([{ "type": "bind", "source": data, "target": "/data", "map_owner": true,
                 "read_only": false }]),
    );
    container.add("/filesystem/read", json!(["/data/**"]));
    container.add("/filesystem/write", json!(["/data/**"]));
    let result = container.run(&["/opt/setid", "/data"]);
    let expected = "chmod 755: worked\nchmod 4755: EPERM\nchmod 2755: EPERM\n\
                    fchmod 4755: EPERM\ncreate 4755: EPERM\ncreate 2755: EPERM\n\
                    mknod 4755: EPERM\ndirectory: worked\nchmod 2755 directory: worked\n";
    assert_eq!(result.stdout, expected, "{}", result.stderr);
    for logged in ["setuid or setgid file /data/plain", "setuid or setgid file /data/created"] {
        assert!(result.stderr.contains(&format!("ebpf: denied: {logged} (pid ")), "{}", result.stderr);
    }
    for entry in fs::read_dir(&data).unwrap() {
        let metadata = entry.unwrap().metadata().unwrap();
        assert!(metadata.is_dir() || metadata.mode() & 0o6000 == 0);
    }

    // A dry run cannot make a rule for it, but says so.
    let learned = container.learn(&["/opt/setid", "/tmp"]);
    let warning = "setuid and setgid files are always refused: /tmp/plain";
    assert!(learned.stderr.contains(warning), "{}", learned.stderr);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn code_needs_an_exec_rule() {
    let mut container = Container::new("code");
    let data = container.dir.join("data");
    fs::create_dir(&data).unwrap();
    // The loader only starts dynamic programs.
    let program = format!("{PROJECT}/rootfs/test/usr/bin/getconf");
    fs::copy(program, data.join("getconf")).unwrap();
    container.add(
        "/mounts",
        json!([{ "type": "bind", "source": data, "target": "/data", "noexec": false }]),
    );
    container.add("/filesystem/read", json!(["/data/**"]));
    let page_size = "/data/getconf PAGE_SIZE";
    let with_loader = "/lib/ld-musl-*.so.1 /data/getconf PAGE_SIZE";
    let refused = "ebpf: denied: exec /data/getconf (pid ";

    for allow_write_exec in [false, true] {
        container.profile["allow_write_exec_memory"] = json!(allow_write_exec);
        for script in [page_size, with_loader] {
            let result = container.shell(script);
            assert_eq!(result.stdout, "", "{script}");
            assert!(result.stderr.contains(refused), "{script}: {}", result.stderr);
        }
    }

    // A dry run makes the rule, and does not ask for more than that.
    container.profile["allow_write_exec_memory"] = json!(false);
    let learned = container.learn(&["/bin/sh", "-c", with_loader]);
    assert_eq!(container.profile["allow_write_exec_memory"], json!(false), "{}", learned.stderr);
    let rules = container.profile["filesystem"]["exec"].as_array().unwrap();
    assert!(rules.contains(&json!("/data/getconf")), "{rules:?}");
    for script in [page_size, with_loader] {
        let result = container.shell(script);
        assert_eq!((result.stdout.as_str(), result.stderr.as_str()), ("4096\n", ""), "{script}");
    }
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn verdicts_do_not_mix_under_load() {
    let mut container = Container::new("race");
    container.with_programs();
    container.profile["cgroup"]["cpus"] = json!(4);
    let result = container.run(&["/opt/race"]);
    assert_eq!(result.stdout.trim(), "race: 0 of 24 processes saw a wrong verdict");
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn ebpf_kills_the_offender_and_spares_the_host() {
    let mut container = Container::new("kill");
    container.profile["on_violation"] = json!("kill");
    // Everything this test process does is a violation of the profile.
    let child = container.start("run", &[], &["/bin/sleep", "7004"]);
    for i in 0..200 {
        let (a, b) = (container.dir.join("a"), container.dir.join(format!("b{i}")));
        fs::write(&a, "x").unwrap();
        fs::hard_link(&a, &b).unwrap();
        fs::rename(&b, container.dir.join("c")).unwrap();
        TcpListener::bind("127.0.0.1:0").unwrap();
    }
    child.signal(libc::SIGTERM);
    child.finish();

    let result = container.shell("ls /srv; echo $?; read x < /srv; echo survived");
    assert_eq!(result.stdout.trim(), "137");
    assert_eq!(result.code, 137);
    assert!(result.stderr.contains("ebpf: killed: read /srv"), "{}", result.stderr);
}

// ---- Shared directories ----------------------------------------------------

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn shares_a_private_home_folder() {
    let mut container = Container::new("home");
    let home = container.dir.join("home");
    for dir in ["", ".ssh", "docs", "docs/private"] {
        fs::create_dir(home.join(dir)).unwrap();
        chown(home.join(dir), Some(1000), Some(1000)).unwrap();
    }
    for file in [".ssh/id", "docs/private/key", "docs/a"] {
        fs::write(home.join(file), "x").unwrap();
        fs::set_permissions(home.join(file), fs::Permissions::from_mode(0o600)).unwrap();
        chown(home.join(file), Some(1000), Some(1000)).unwrap();
    }
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let source = home.to_str().unwrap();

    container.check(
        &["--bind", &format!("{source}:/home/me")],
        &[(true, "cat /home/me/docs/a"), (false, "echo x > /home/me/docs/new")],
    );

    container.profile["filesystem"]["deny"] =
        json!(["/home/me/.ssh/**", "/home/me/docs/private/**"]);
    container.check(
        &["--bind", &format!("{source}:/home/me:rw")],
        &[
            (true, "test $(stat -c %u /home/me/docs/a) = 1000"),
            (true, "cat /home/me/docs/a"),
            (true, "echo x > /home/me/docs/new"),
            (true, "mkdir /home/me/dir && mv /home/me/dir /home/me/dir2"),
            (false, "cp /bin/busybox /home/me/true && /home/me/true"),
            (false, "cat /home/me/.ssh/id"),
            (false, "ls /home/me/.ssh"),
            (false, "echo x > /home/me/.ssh/new"),
            (false, "cat /home/me/docs/private/key"),
            (false, "mv /home/me/.ssh /home/me/x"),
            (false, "mv /home/me/docs /home/me/docs2"),
            (false, "ln -s /home/me/.ssh/id /home/me/l && cat /home/me/l"),
            (false, "cat /proc/self/root/home/me/.ssh/id"),
        ],
    );
    let created = fs::metadata(home.join("docs/new")).unwrap();
    assert_eq!((created.uid(), created.gid()), (1000, 1000));

    // Mapping root would let the container create setuid root programs.
    let mapped = json!([{ "type": "bind", "source": "/etc", "target": "/etc2", "map_owner": true }]);
    container.add("/mounts", mapped);
    let result = container.shell("echo started");
    assert_eq!((result.code, result.stdout.as_str()), (SETUP_FAILED, ""));
}

// ---- Dry runs --------------------------------------------------------------

impl Container {
    /// Remove all rules, and add a writable directory.
    fn without_rules(&mut self) -> &mut Self {
        self.with_programs();
        self.add("/mounts", json!([{ "type": "tmpfs", "target": "/data", "read_only": false }]));
        for section in ["seccomp", "filesystem", "network"] {
            self.profile.as_object_mut().unwrap().remove(section);
        }
        self
    }

    /// Dry-run a program and continue with the profile that came out.
    fn learn(&mut self, program: &[&str]) -> Finished {
        let output = self.dir.join("learned.json");
        let options = ["--output", output.to_str().unwrap()];
        let result = finish(self.command("dry-run", &options, program).spawn().unwrap());
        let learned = fs::read_to_string(&output).unwrap_or_else(|_| panic!("{}", result.stderr));
        self.profile = serde_json::from_str(&learned).unwrap();
        result
    }
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn dry_run_profile_allows_the_same_and_no_more() {
    let used = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let [used, unused] = [&used, &unused].map(|l| l.local_addr().unwrap().port().to_string());

    let mut container = Container::new("learn-app");
    container.without_rules().profile["network"] = json!({ "mode": "host" });
    container.learn(&["/opt/app", &used]);
    let result = container.run(&[]);
    assert_eq!((result.code, result.stdout.as_str()), (0, "app ok\n"), "{}", result.stderr);
    assert_eq!(result.stderr, "");

    let result = container.run(&["/opt/app", &used, &unused]);
    assert_eq!(result.stdout.matches("refused").count(), 3, "{}", result.stdout);
    assert!(!result.stdout.contains("ALLOWED"), "{}", result.stdout);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn dry_run_misses_nothing() {
    let mut container = Container::new("learn-many");
    container.without_rules().learn(&["/opt/many"]);
    let result = container.run(&[]);
    assert_eq!(result.stdout.trim(), "many: 0 failures", "{}", result.stderr);

    // Temporary names and process IDs are different the second time.
    let mut container = Container::new("learn-shell");
    container.without_rules().learn(&[
        "/bin/sh",
        "-c",
        "f=$(mktemp) && echo a > $f && cat $f && rm $f && grep -c Name /proc/self/status && ps | wc -l",
    ]);
    let result = container.run(&[]);
    assert_eq!((result.code, result.stderr.as_str()), (0, ""), "{}", result.stdout);
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn dry_run_reports_problems() {
    let mut container = Container::new("learn-problems");
    container.without_rules();
    let output = container.dir.join("out.json");
    let options = ["--output", output.to_str().unwrap()];

    let result = finish(container.command("dry-run", &options, &["/no/such"]).spawn().unwrap());
    assert_eq!(result.code, SETUP_FAILED);
    assert!(result.stderr.contains("nothing to record"), "{}", result.stderr);
    assert!(!output.exists());

    // A service is stopped with a signal, and still gets its profile.
    let child = container.start("dry-run", &options, &["/bin/sleep", "7005"]);
    child.signal(libc::SIGTERM);
    assert_eq!(child.finish().code, 128 + libc::SIGTERM);
    assert!(output.exists());

    fs::write(&output, "precious").unwrap();
    let result = finish(container.command("dry-run", &options, &["/bin/true"]).spawn().unwrap());
    assert_eq!(result.code, SETUP_FAILED);
    assert_eq!(fs::read_to_string(&output).unwrap(), "precious");

    // An address outside the container's own network.
    let script = "touch /data/a; ln /data/a /data/b; nc -w 1 192.0.2.1 80";
    let result = container.learn(&["/bin/sh", "-c", script]);
    assert!(result.stderr.contains("no rule for 192.0.2.1"), "{}", result.stderr);
    assert!(result.stderr.contains("hard links are always refused"), "{}", result.stderr);
}

// ---- Ubuntu ----------------------------------------------------------------

/// The other tests use Alpine, with musl and busybox. This covers glibc and
/// separate, dynamically linked programs.
/// The Ubuntu or Arch Linux example.
fn glibc_example(name: &str, distribution: &str) -> Container {
    let mut container = Container::from_example(
        name,
        &format!("examples/{distribution}-web.json"),
        &format!("rootfs/test-{distribution}"),
    );
    // The NAT test covers its network, without involving the real host's.
    container.profile["network"] = json!({ "mode": "none" });
    container
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn ubuntu_example_works() {
    check_glibc_example("ubuntu", "26.04");
}

#[cfg(target_arch = "x86_64")] // Arch supports nothing else.
#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn arch_example_works() {
    check_glibc_example("arch", "rolling");
}

fn check_glibc_example(distribution: &str, version: &str) {
    let container = glibc_example(distribution, distribution);
    let result = container.run(&[
        "/usr/bin/bash",
        "-c",
        "set -e; . /etc/os-release; echo $ID ${VERSION_ID:-$BUILD_ID}; id -u; id -un; id -gn; hostname=$(uname -n); \
         echo $hostname; printf '%s\\n' b a | sort | head -n 1; grep NoNewPrivs /proc/self/status; \
         f=$(mktemp); echo data > $f; cat $f; rm $f",
    ]);
    // Nothing on stderr also means that the profile has all the rules it needs.
    assert_eq!((result.code, result.stderr.as_str()), (0, ""), "{}", result.stdout);
    let words = result.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    let user = format!("1000 {distribution} {distribution}");
    assert_eq!(words, format!("{distribution} {version} {user} sandbox a NoNewPrivs: 1 data"));

    container.check(
        &[],
        &[
            (false, "echo x > /etc/x"),
            (false, "cp /usr/bin/bash /tmp/bash && /tmp/bash -c :"),
            (false, "echo x > /tmp/a && ln /tmp/a /tmp/b"),
            (false, "ls /var"),
        ],
    );
}

#[test]
#[ignore = "needs root; use `make test-sandbox`"]
fn ubuntu_dry_run_round_trip() {
    let mut container = glibc_example("ubuntu-learn", "ubuntu");
    container.without_rules().learn(&[
        "/usr/bin/bash",
        "-c",
        "f=$(mktemp) && ls -l /etc | sort > $f && grep -c passwd $f && rm $f",
    ]);
    let result = container.run(&[]);
    assert_eq!((result.code, result.stderr.as_str()), (0, ""), "{}", result.stdout);
}
