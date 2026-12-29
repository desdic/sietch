//! Profiles made of several files: `include` lists others to start from.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};

use crate::config::Profile;
use crate::home;

/// Read a profile and everything it includes into one JSON object.
pub fn load(path: &Path) -> Result<Value> {
    let mut profile = load_file(path, &mut Vec::new())?;
    // Needs the final HOME, which can be in another file than the paths.
    home::expand_container_paths(&mut profile)
        .with_context(|| format!("invalid profile {}", path.display()))?;
    Ok(profile)
}

/// `parents` are the files that led here.
fn load_file(path: &Path, parents: &mut Vec<PathBuf>) -> Result<Value> {
    let name = path.display();
    let id = fs::canonicalize(path).with_context(|| format!("cannot read profile {name}"))?;
    ensure!(!parents.contains(&id), "{name} includes itself");
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read profile {name}"))?;
    let mut own = parse(&text).with_context(|| format!("invalid profile {name}"))?;

    let path = std::path::absolute(path)?;
    let dir = path.parent().unwrap_or(Path::new("/"));
    let includes: Vec<PathBuf> = match own.remove("include") {
        Some(list) => serde_json::from_value(list)
            .with_context(|| format!("invalid profile {name}: include must be a list of files"))?,
        None => Vec::new(),
    };
    // Relative to the file it is in, not to the one that includes it.
    let make_absolute = |value: Option<&mut Value>| -> Result<()> {
        if let Some(Value::String(path)) = value {
            let expanded = home::expand(path, home::on_host)?;
            *path = dir.join(expanded).to_str().context("paths must be valid UTF-8")?.to_string();
        }
        Ok(())
    };
    make_absolute(own.get_mut("rootfs").and_then(|rootfs| rootfs.get_mut("path")))?;
    for mount in own.get_mut("mounts").and_then(Value::as_array_mut).into_iter().flatten() {
        make_absolute(mount.get_mut("source"))?;
    }

    parents.push(id);
    let mut merged = json!({});
    for include in includes {
        let include = home::expand(include.to_str().context("paths must be valid UTF-8")?, home::on_host)?;
        let part = load_file(&dir.join(include), parents)
            .with_context(|| format!("included from {name}"))?;
        merge(&mut merged, part, "");
    }
    parents.pop();
    merge(&mut merged, Value::Object(own), "");
    Ok(merged)
}

fn parse(text: &str) -> Result<Map<String, Value>> {
    let Value::Object(own) = serde_json::from_str::<Strict>(text)?.0 else {
        bail!("it must be a JSON object");
    };
    // Check it now, while it is still clear which file a mistake is in. A part
    // does not need the required fields, so fill those in.
    let mut complete = json!({
        "name": "", "command": [], "rootfs": { "path": "" },
        "user": { "uid": 0, "gid": 0 },
        "seccomp": { "syscalls": [] }
    });
    let mut settings = own.clone();
    settings.remove("include");
    merge(&mut complete, Value::Object(settings), "");
    serde_json::from_value::<Profile>(complete)?;
    Ok(own)
}

/// Put `new` on top of `base`. Objects are merged and lists are joined, except
/// for `command`, whose items only make sense together.
fn merge(base: &mut Value, new: Value, field: &str) {
    match (base, new) {
        (Value::Object(base), Value::Object(new)) => {
            for (key, value) in new {
                match base.get_mut(&key) {
                    Some(old) => merge(old, value, &key),
                    None => {
                        base.insert(key, value);
                    }
                }
            }
        }
        (Value::Array(base), Value::Array(new)) if field != "command" => {
            for item in new {
                // A mount replaces an earlier one, in the same position, as
                // later ones can be inside it.
                let same_target = |old: &Value| {
                    field == "mounts" && old["target"] == item["target"]
                };
                match base.iter_mut().find(|old| **old == item || same_target(old)) {
                    Some(old) => *old = item,
                    None => base.push(item),
                }
            }
        }
        (base, new) => *base = new,
    }
}

/// Any JSON value, but without repeated keys. serde_json would keep only the
/// last one, which could silently lose a list of denied paths.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut list = Vec::new();
        while let Some(Strict(item)) = items.next_element()? {
            list.push(item);
        }
        Ok(Value::Array(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = entries.next_key::<String>()? {
            if map.contains_key(&key) {
                return Err(A::Error::custom(format!("duplicate field `{key}`")));
            }
            let Strict(value) = entries.next_value()?;
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write files into a new directory and load `main.json` from it.
    fn load_files(test: &str, files: &[(&str, &str)]) -> Result<Value, String> {
        let dir = std::env::temp_dir().join(format!("sietch-{test}-{}", std::process::id()));
        for (name, text) in files {
            let path = dir.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let result = load(&dir.join("main.json"));
        fs::remove_dir_all(&dir).unwrap();
        let shorten = |text: String| text.replace(&format!("{}/", dir.display()), "");
        result
            .map(|value| serde_json::from_str(&shorten(value.to_string())).unwrap())
            .map_err(|e| shorten(format!("{e:#}")))
    }

    #[test]
    fn merges_in_order() {
        let merged = load_files(
            "merge",
            &[
                (
                    "parts/a.json",
                    r#"{ "command": ["/a", "-x"], "rootfs": { "path": "../root", "noexec": true },
                         "env": { "A": "1", "B": "1" }, "on_violation": "log",
                         "seccomp": { "syscalls": ["read", "write"] },
                         "mounts": [{ "type": "tmpfs", "target": "/m", "size": "1M" },
                                    { "type": "bind", "source": "f/n", "target": "/m/n" }] }"#,
                ),
                ("parts/b.json", r#"{ "include": ["c.json"], "env": { "B": "2" } }"#),
                ("parts/c.json", r#"{ "filesystem": { "deny": ["/secret"] } }"#),
                (
                    "main.json",
                    r#"{ "include": ["parts/a.json", "parts/b.json", "parts/c.json"],
                         "command": ["/main"], "on_violation": "deny",
                         "rootfs": { "noexec": false },
                         "seccomp": { "syscalls": ["write", "execve"] },
                         "mounts": [{ "type": "tmpfs", "target": "/m", "size": "2M" }] }"#,
                ),
            ],
        );
        assert_eq!(
            merged.unwrap(),
            json!({
                "command": ["/main"],
                "rootfs": { "path": "parts/../root", "noexec": false },
                "env": { "A": "1", "B": "2" },
                "on_violation": "deny",
                "seccomp": { "syscalls": ["read", "write", "execve"] },
                "filesystem": { "deny": ["/secret"] },
                "mounts": [{ "type": "tmpfs", "target": "/m", "size": "2M" },
                           { "type": "bind", "source": "parts/f/n", "target": "/m/n" }]
            })
        );
    }

    #[test]
    fn says_which_file_is_wrong() {
        let error = |part: &str| {
            let main = r#"{ "include": ["part.json"] }"#;
            load_files("errors", &[("main.json", main), ("part.json", part)]).unwrap_err()
        };
        for (part, reason) in [
            (r#"{ "include": ["main.json"] }"#, "main.json includes itself"),
            (r#"{ "include": ["none.json"] }"#, "none.json"),
            (r#"{ "include": "a.json" }"#, "include must be a list"),
            (r#"{ "no_such_field": 1 }"#, "invalid profile part.json: unknown field"),
            (r#"{ "filesystem": { "read": "/" } }"#, "invalid profile part.json: invalid type"),
            (r#"{ "filesystem": { "deny": ["/a"], "deny": [] } }"#, "duplicate field `deny`"),
            ("[]", "must be a JSON object"),
        ] {
            let error = error(part);
            assert!(error.contains(reason), "{part}: {error}");
            assert!(error.starts_with("included from main.json"), "{error}");
        }
    }
}
