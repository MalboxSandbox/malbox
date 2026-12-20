//! Seccomp profile for hardened containers.
//!
//! Derived from Podman's default profile (vendored in `seccomp/`) by
//! removing syscalls that widen the kernel attack surface or let a process
//! build new namespaces and mounts, and by allowing `clone` only without
//! namespace flags.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Podman's default seccomp profile (containers/common).
const PODMAN_DEFAULT: &str = include_str!("../seccomp/podman-default.json");

/// File name of the written profile.
const PROFILE_FILE: &str = "malbox-plugin-seccomp.json";

/// Syscalls removed from every allow rule of the Podman default profile.
pub(crate) const DENIED_SYSCALLS: &[&str] = &[
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
    "unshare",
    "setns",
    "mount",
    "umount2",
    "pivot_root",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
];

/// Syscalls removed from every allow rule and re-added under the rules of
/// [`clone_rules`].
const NAMESPACE_SYSCALLS: &[&str] = &["clone", "clone3"];

/// `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
/// CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`: `clone` is allowed only
/// when all of these are clear.
const CLONE_NAMESPACE_FLAGS: u64 = 0x7E02_0000;

/// `ENOSYS`, so glibc falls back from `clone3` to `clone`.
const ENOSYS: u64 = 38;

/// The malbox plugin seccomp profile as JSON.
///
/// # Panics
///
/// Panics if the vendored profile is not valid JSON, which is fixed at
/// compile time.
pub(crate) fn malbox_profile() -> serde_json::Value {
    let mut profile: serde_json::Value =
        serde_json::from_str(PODMAN_DEFAULT).expect("vendored seccomp profile is valid JSON");
    if let Some(rules) = profile
        .get_mut("syscalls")
        .and_then(serde_json::Value::as_array_mut)
    {
        rules.retain_mut(|rule| {
            let Some(names) = rule
                .get_mut("names")
                .and_then(serde_json::Value::as_array_mut)
            else {
                return true;
            };
            names.retain(|n| {
                n.as_str().is_none_or(|n| {
                    !DENIED_SYSCALLS.contains(&n) && !NAMESPACE_SYSCALLS.contains(&n)
                })
            });
            !names.is_empty()
        });
        rules.extend(clone_rules());
    }
    profile
}

/// `clone` without namespace flags (its flags are the second argument on
/// s390), and `clone3`, whose flags live in a struct seccomp cannot read,
/// failing with `ENOSYS`.
fn clone_rules() -> [serde_json::Value; 3] {
    let s390 = serde_json::json!({ "arches": ["s390", "s390x"] });
    let clone = |flags_index: u32| {
        serde_json::json!({
            "names": ["clone"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{
                "index": flags_index,
                "value": CLONE_NAMESPACE_FLAGS,
                "valueTwo": 0,
                "op": "SCMP_CMP_MASKED_EQ",
            }],
        })
    };
    let mut clone_flags_first = clone(0);
    clone_flags_first["excludes"] = s390.clone();
    let mut clone_s390 = clone(1);
    clone_s390["includes"] = s390;
    [
        clone_flags_first,
        clone_s390,
        serde_json::json!({
            "names": ["clone3"],
            "action": "SCMP_ACT_ERRNO",
            "errnoRet": ENOSYS,
        }),
    ]
}

/// Write the profile to `dir/malbox-plugin-seccomp.json` (mode 0644) and
/// return its path.
///
/// # Errors
///
/// Fails when the file cannot be written or its mode cannot be set.
pub(crate) fn write_profile(dir: &Path) -> std::io::Result<PathBuf> {
    let path = dir.join(PROFILE_FILE);
    let json = serde_json::to_vec_pretty(&malbox_profile()).map_err(std::io::Error::other)?;
    std::fs::write(&path, json)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names of every rule with `action`.
    fn names_with(profile: &serde_json::Value, action: &str) -> Vec<String> {
        profile["syscalls"]
            .as_array()
            .expect("syscalls array")
            .iter()
            .filter(|rule| rule["action"] == action)
            .flat_map(|rule| rule["names"].as_array().cloned().unwrap_or_default())
            .filter_map(|n| n.as_str().map(ToString::to_string))
            .collect()
    }

    /// Rules naming `syscall`.
    fn rules_for<'a>(profile: &'a serde_json::Value, syscall: &str) -> Vec<&'a serde_json::Value> {
        profile["syscalls"]
            .as_array()
            .expect("syscalls array")
            .iter()
            .filter(|rule| {
                rule["names"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|n| n == syscall))
            })
            .collect()
    }

    #[test]
    fn profile_drops_denied_syscalls() {
        let profile = malbox_profile();
        let names = names_with(&profile, "SCMP_ACT_ALLOW");
        for denied in DENIED_SYSCALLS {
            assert!(!names.iter().any(|n| n == denied), "{denied} still allowed");
        }
        assert!(names.iter().any(|n| n == "read"), "read must stay allowed");
        assert!(
            profile["syscalls"]
                .as_array()
                .expect("syscalls array")
                .iter()
                .all(|rule| rule["names"].as_array().is_none_or(|n| !n.is_empty())),
            "rules with no names left must be dropped"
        );
    }

    #[test]
    fn clone_is_allowed_only_without_namespace_flags() {
        let profile = malbox_profile();
        let rules = rules_for(&profile, "clone");
        assert_eq!(rules.len(), 2, "one rule per flags position: {rules:#?}");
        for rule in &rules {
            assert_eq!(rule["action"], "SCMP_ACT_ALLOW");
            assert_eq!(rule["names"], serde_json::json!(["clone"]));
            let args = rule["args"].as_array().expect("clone rule has args");
            assert_eq!(args.len(), 1);
            assert_eq!(args[0]["op"], "SCMP_CMP_MASKED_EQ");
            assert_eq!(args[0]["value"], CLONE_NAMESPACE_FLAGS);
            assert_eq!(args[0]["valueTwo"], 0);
        }
        let s390 = serde_json::json!({ "arches": ["s390", "s390x"] });
        let index_of = |arches: &str| {
            rules
                .iter()
                .find(|rule| rule[arches] == s390)
                .map(|rule| rule["args"][0]["index"].clone())
        };
        assert_eq!(index_of("excludes"), Some(serde_json::json!(0)));
        assert_eq!(index_of("includes"), Some(serde_json::json!(1)));
        // CLONE_NEWUSER, CLONE_NEWNS and CLONE_NEWNET are among the flags.
        for flag in [0x1000_0000, 0x0002_0000, 0x4000_0000] {
            assert_ne!(CLONE_NAMESPACE_FLAGS & flag, 0, "{flag:#x} not masked");
        }
    }

    #[test]
    fn clone3_fails_with_enosys() {
        let profile = malbox_profile();
        let rules = rules_for(&profile, "clone3");
        assert_eq!(rules.len(), 1, "{rules:#?}");
        assert_eq!(rules[0]["action"], "SCMP_ACT_ERRNO");
        assert_eq!(rules[0]["errnoRet"], 38);
        assert!(rules[0].get("args").is_none(), "clone3 is denied outright");
    }

    #[test]
    fn writes_profile_with_mode_0644() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_profile(dir.path()).unwrap();
        assert_eq!(path, dir.path().join(PROFILE_FILE));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(written, malbox_profile());
    }
}
