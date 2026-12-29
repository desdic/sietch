//! `~` in the paths of a profile. On the host it is the home folder of whoever
//! started sietch, and in the container it is HOME from the profile.

use std::env;

use anyhow::{ensure, Context, Result};
use nix::unistd::{getuid, Uid, User};
use serde_json::Value;

/// Replace a leading `~`, if there is one. `home` is only used in that case.
pub fn expand(path: &str, home: impl Fn() -> Result<String>) -> Result<String> {
    match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            let home = home().with_context(|| format!("cannot use '{path}'"))?;
            ensure!(home.starts_with('/'), "cannot use '{path}': '{home}' is not an absolute path");
            let full = format!("{}{rest}", home.trim_end_matches('/'));
            Ok(if full.is_empty() { "/".into() } else { full })
        }
        _ => Ok(path.into()),
    }
}

/// The home folder on the host.
pub fn on_host() -> Result<String> {
    let id = started_by(getuid(), env::var("SUDO_UID").ok().as_deref());
    let user = User::from_uid(id)?.with_context(|| format!("user {id} does not exist"))?;
    Ok(user.dir.to_str().context("the home folder must be valid UTF-8")?.into())
}

/// With sudo, HOME can be root's, so go by the user who ran that.
fn started_by(user: Uid, sudo_user: Option<&str>) -> Uid {
    match sudo_user.and_then(|id| id.parse().ok()) {
        Some(id) if user.is_root() => Uid::from_raw(id),
        _ => user,
    }
}

/// HOME in the container.
pub fn in_container(home: Option<&str>) -> Result<String> {
    Ok(home.context("the profile's env has no HOME")?.into())
}

/// Replace `~` in everything that is a path in the container.
pub fn expand_container_paths(profile: &mut Value) -> Result<()> {
    let home = profile["env"]["HOME"].as_str().map(String::from);
    let mut paths: Vec<&mut Value> = Vec::new();
    for (name, setting) in profile.as_object_mut().into_iter().flatten() {
        match name.as_str() {
            "working_dir" => paths.push(setting),
            "mounts" => {
                let mounts = setting.as_array_mut().into_iter().flatten();
                paths.extend(mounts.filter_map(|mount| mount.get_mut("target")));
            }
            // All of its fields are lists of paths.
            "filesystem" => {
                let lists = setting.as_object_mut().into_iter().flatten();
                paths.extend(lists.filter_map(|(_, list)| list.as_array_mut()).flatten());
            }
            _ => {}
        }
    }
    for path in paths {
        if let Value::String(text) = path {
            *text = expand(text, || in_container(home.as_deref()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn expands_only_a_leading_tilde() {
        let at = |home: &'static str, path| expand(path, || Ok(home.into())).unwrap();
        for (path, expected) in [
            ("~", "/home/me"),
            ("~/a", "/home/me/a"),
            ("~/**", "/home/me/**"),
            ("/a/~/b", "/a/~/b"),
            ("~other/a", "~other/a"),
            ("a", "a"),
        ] {
            assert_eq!(at("/home/me", path), expected);
        }
        assert_eq!((at("/", "~"), at("/", "~/a")), ("/".into(), "/a".into()));
        assert!(expand("~/a", || Ok("home".into())).is_err());
    }

    #[test]
    fn sudo_keeps_the_home_folder() {
        let (root, me) = (Uid::from_raw(0), Uid::from_raw(1000));
        assert_eq!(started_by(root, Some("1000")), me);
        assert_eq!(started_by(root, None), root);
        assert_eq!(started_by(root, Some("x")), root);
        // Left over in the environment, but not running as root.
        assert_eq!(started_by(me, Some("1001")), me);
    }

    #[test]
    fn expands_paths_in_the_container() {
        let mut profile = json!({
            "env": { "HOME": "/h", "OTHER": "~/x" }, "working_dir": "~/w", "command": ["~/c"],
            "mounts": [{ "type": "tmpfs", "target": "~" }],
            "filesystem": { "read": ["~/**", "/etc/**"], "deny": ["~/.ssh/**"] }
        });
        let mut without_home = profile.clone();
        expand_container_paths(&mut profile).unwrap();
        assert_eq!(
            profile,
            json!({
                "env": { "HOME": "/h", "OTHER": "~/x" }, "working_dir": "/h/w",
                "command": ["~/c"],
                "mounts": [{ "type": "tmpfs", "target": "/h" }],
                "filesystem": { "read": ["/h/**", "/etc/**"], "deny": ["/h/.ssh/**"] }
            })
        );
        // Leaving a rule as it is could lose a denied path.
        without_home["env"] = json!({});
        let error = expand_container_paths(&mut without_home).unwrap_err();
        assert!(format!("{error:#}").contains("no HOME"), "{error:#}");
    }
}
