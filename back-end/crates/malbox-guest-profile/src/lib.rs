//! Guest profiles: operator templates that generate every guest-visible name,
//! path, port, account and certificate name malbox uses in an analysis guest.
//!
//! A [`Template`] (`<profiles_dir>/<name>.toml`, or the built-in `default`)
//! is instantiated once per snapshot into a [`ProfileInstance`], which in
//! turn resolves a [`DetonationNames`] for every detonation.

mod instance;
mod slot;
mod template;

pub use instance::{
    Bind, DetonationNames, DetonationPatterns, GuestDirs, GuestUser, PluginPatterns, PluginSlots,
    ProfileInstance,
};
pub use slot::{CharClass, Slot};
pub use template::Template;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Built-in `default` template; reproduces malbox's historical names.
pub const DEFAULT_TEMPLATE: &str = include_str!("default.toml");

/// Guest operating system a guest profile is resolved for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum GuestPlatform {
    /// Windows guests.
    Windows,
    /// Linux guests.
    Linux,
}

impl GuestPlatform {
    /// `windows` or `linux`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
}

/// Failure to load, instantiate or resolve a guest profile.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileError {
    /// No template of that name.
    #[error("guest profile '{name}' not found in {}", dir.display())]
    NotFound {
        /// Requested template.
        name: String,
        /// Directory searched.
        dir: PathBuf,
    },
    /// The template file could not be read.
    #[error("guest profile {template}: cannot read {}: {source}", path.display())]
    Io {
        /// Template name.
        template: String,
        /// File that failed.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Malformed template or a resolved value that breaks a rule.
    #[error("guest profile {template}: {message}")]
    Invalid {
        /// Template name.
        template: String,
        /// What is wrong.
        message: String,
    },
    /// Two plugins' slots resolve to the same value.
    #[error(
        "guest profile {template}: slot {slot} resolves to the same value for plugins {a} and {b}; use {{plugin}}, {{index}} or a random token"
    )]
    Clash {
        /// Template name.
        template: String,
        /// Colliding slot.
        slot: &'static str,
        /// Plugin that already holds the value.
        a: String,
        /// Plugin being added.
        b: String,
    },
    /// A folder token the guest agent did not report.
    #[error("the guest agent reports no folder for {{{token}}}")]
    Folder {
        /// Folder token name.
        token: String,
    },
}

/// 64-bit FNV-1a hash of `s`; mixes plugin names into guest profile seeds.
#[must_use]
pub fn fnv1a64(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Guest profile templates in a directory, plus the built-in `default`.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    dir: PathBuf,
}

impl ProfileStore {
    /// Store over `dir` (need not exist).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Directory of the store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load template `name`: `<dir>/<name>.toml`, else the built-in for
    /// `default`.
    ///
    /// # Errors
    ///
    /// [`ProfileError::NotFound`] when there is no such template;
    /// [`ProfileError::Io`] when the file cannot be read; any parse error of
    /// [`Template::parse`].
    pub fn load(&self, name: &str) -> Result<Template, ProfileError> {
        let usable = !name.is_empty()
            && !name.starts_with('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !usable {
            return Err(ProfileError::NotFound {
                name: name.to_string(),
                dir: self.dir.clone(),
            });
        }
        let path = self.dir.join(format!("{name}.toml"));
        match std::fs::read_to_string(&path) {
            Ok(text) => Template::parse(name, &text, &self.dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if name == "default" {
                    Template::parse(name, DEFAULT_TEMPLATE, &self.dir)
                } else {
                    Err(ProfileError::NotFound {
                        name: name.to_string(),
                        dir: self.dir.clone(),
                    })
                }
            }
            Err(source) => Err(ProfileError::Io {
                template: name.to_string(),
                path,
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn builtin() -> Template {
        Template::parse("default", DEFAULT_TEMPLATE, Path::new("/nonexistent")).unwrap()
    }

    fn with_plugins(t: &Template, platform: GuestPlatform, plugins: &[&str]) -> ProfileInstance {
        let mut p = t.instantiate(platform, "win10-x64", 7).unwrap();
        let names: Vec<String> = plugins.iter().map(|s| (*s).to_string()).collect();
        p.add_plugins(&names).unwrap();
        p
    }

    fn windows_folders() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "temp".to_string(),
                "C:\\Users\\u\\AppData\\Local\\Temp\\".to_string(),
            ),
            ("sample_dir".to_string(), "C:\\malbox\\samples".to_string()),
        ])
    }

    /// Template text: the built-in with `from` replaced by `to`.
    fn variant(from: &str, to: &str) -> String {
        assert!(DEFAULT_TEMPLATE.contains(from), "{from}");
        DEFAULT_TEMPLATE.replacen(from, to, 1)
    }

    #[test]
    fn default_template_reproduces_legacy_names() {
        let t = builtin();
        let w = with_plugins(&t, GuestPlatform::Windows, &["scanner"]);
        assert_eq!(w.server_name, "win10-x64.guest.malbox");
        assert_eq!(w.port_base, 50051);
        assert_eq!(w.bind, Bind::Any);
        assert_eq!(w.user.name, "John");
        assert_eq!(w.user.password.as_deref(), Some("malbox!sandbox42"));
        assert_eq!(w.dirs.sample, "C:\\malbox\\samples");
        assert_eq!(w.dirs.artifact, "C:\\malbox\\artifacts");
        assert_eq!(w.dirs.stash, "C:\\malbox\\stash");
        assert_eq!(w.dirs.log, "C:\\malbox\\logs");
        assert_eq!(w.dirs.external_log, "C:\\malbox\\ext-logs");
        let s = w.plugin("scanner").unwrap();
        assert_eq!((s.index, s.port), (0, 50051));
        assert_eq!(
            s.file,
            "C:\\ProgramData\\malbox\\plugins\\scanner\\scanner.exe"
        );
        assert_eq!(s.task_folder.as_deref(), Some("\\"));
        assert_eq!(s.task_name.as_deref(), Some("malbox-scanner"));
        assert_eq!(
            s.task_description.as_deref(),
            Some("Malbox guest plugin: scanner")
        );
        assert_eq!(
            s.firewall_rule.as_deref(),
            Some("Malbox Guest Plugin scanner (TCP 50051)")
        );
        assert_eq!(s.autostart, None);

        let l = with_plugins(&t, GuestPlatform::Linux, &["scanner"]);
        assert_eq!(l.user.name, "sandbox");
        assert_eq!(l.user.password, None);
        assert_eq!(l.dirs.sample, "/tmp/malbox/samples");
        assert_eq!(l.dirs.artifact, "/tmp/malbox/artifacts");
        assert_eq!(l.dirs.stash, "/tmp/malbox/stash");
        assert_eq!(l.dirs.log, "/tmp/malbox/logs");
        assert_eq!(l.dirs.external_log, "/tmp/malbox/ext-logs");
        let s = l.plugin("scanner").unwrap();
        assert_eq!(s.file, "/opt/malbox/plugins/scanner/scanner");
        assert_eq!(
            s.autostart.as_deref(),
            Some("/opt/malbox/autostart/scanner.sh")
        );
        assert_eq!(s.task_name, None);

        let task = w.task(3, "dir/My File.exe", &windows_folders()).unwrap();
        assert_eq!(task.sample_root, None);
        assert_eq!(task.sample_name, "dir/My_File.exe");
        let suffix = task
            .stage_dir
            .strip_prefix("C:\\Users\\u\\AppData\\Local\\Temp\\")
            .unwrap();
        assert!(suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(task.helper_stem.len(), 8);
        assert_eq!(Path::new(&task.spec_name).extension(), Some("tmp".as_ref()));
    }

    #[test]
    fn same_seed_same_instance() {
        let text = variant(
            "[vars]",
            "[vars]\ncode = { from = \"random\", class = \"hex\", len = [4, 12] }",
        );
        let text = text.replace("malbox-{plugin}", "{code}-{plugin}");
        let t = Template::parse("default", &text, Path::new("/x")).unwrap();
        let a = with_plugins(&t, GuestPlatform::Windows, &["a", "b"]);
        let b = with_plugins(&t, GuestPlatform::Windows, &["a", "b"]);
        assert_eq!(a, b);
        assert_eq!(
            a.task(9, "s.exe", &windows_folders()).unwrap(),
            b.task(9, "s.exe", &windows_folders()).unwrap()
        );
        let other = t
            .instantiate(GuestPlatform::Windows, "win10-x64", 8)
            .unwrap();
        assert_ne!(a.vars, other.vars);
        let json = serde_json::to_value(&a).unwrap();
        assert_eq!(serde_json::from_value::<ProfileInstance>(json).unwrap(), a);
    }

    #[test]
    fn filters_apply() {
        let text = variant(
            "server_name = \"{machine_label}.guest.malbox\"",
            "server_name = \"{label|dns}.{machine_label|compact}.lan\"",
        )
        .replace("[vars]", "[vars]\nlabel = \"Front Desk_PC\"");
        let t = Template::parse("default", &text, Path::new("/x")).unwrap();
        let p = t.instantiate(GuestPlatform::Linux, "win10-x64", 1).unwrap();
        assert_eq!(p.server_name, "front-desk-pc.win10x64.lan");
    }

    #[test]
    fn forward_reference_is_rejected() {
        let text = variant("[vars]", "[vars]\na = \"x{b}\"\nb = \"y\"");
        let err = Template::parse("default", &text, Path::new("/x")).unwrap_err();
        assert!(err.to_string().contains("defined later"), "{err}");
        let text = variant("[vars]", "[vars]\nb = \"y\"\na = \"x{b}\"");
        assert!(Template::parse("default", &text, Path::new("/x")).is_ok());
    }

    #[test]
    fn self_reference_is_rejected() {
        let text = variant("[vars]", "[vars]\na = \"x{a}\"");
        let err = Template::parse("default", &text, Path::new("/x")).unwrap_err();
        assert!(err.to_string().contains("refers to itself"), "{err}");
    }

    #[test]
    fn dirs_differing_only_by_separators_clash() {
        let text = variant(
            "artifact_dir     = \"C:/malbox/artifacts\"",
            "artifact_dir     = \"C:/malbox//samples/\"",
        );
        let err = Template::parse("default", &text, Path::new("/x"))
            .and_then(|t| t.instantiate(GuestPlatform::Windows, "m", 1))
            .unwrap_err();
        assert!(err.to_string().contains("same directory"), "{err}");
    }

    #[test]
    fn folder_token_only_first_in_task_dirs() {
        for (from, to) in [
            ("dir    = \"{temp}/{random:8}\"", "dir    = \"C:/x/{temp}\""),
            ("helper = \"{random:8}\"", "helper = \"{temp}\""),
            (
                "sample_dir       = \"C:/malbox/samples\"",
                "sample_dir       = \"{temp}/s\"",
            ),
        ] {
            let err = Template::parse("default", &variant(from, to), Path::new("/x")).unwrap_err();
            assert!(
                err.to_string().contains("only allowed at the start"),
                "{to}: {err}"
            );
        }
        let text = variant("dir  = \"{sample_dir}\"", "dir  = \"{desktop}/work\"");
        let t = Template::parse("default", &text, Path::new("/x")).unwrap();
        let p = with_plugins(&t, GuestPlatform::Windows, &["a"]);
        let err = p.task(1, "s.exe", &windows_folders()).unwrap_err();
        assert!(
            matches!(&err, ProfileError::Folder { token } if token == "desktop"),
            "{err}"
        );
        let mut folders = windows_folders();
        folders.insert("desktop".into(), "C:\\Users\\u\\Desktop".into());
        let task = p.task(1, "s.exe", &folders).unwrap();
        assert_eq!(
            task.sample_root.as_deref(),
            Some("C:\\Users\\u\\Desktop\\work")
        );
    }

    #[test]
    fn clashing_files_are_redrawn_then_rejected() {
        let random = variant(
            "file             = \"C:/ProgramData/malbox/plugins/{plugin}/{plugin}.exe\"",
            "file             = \"C:/apps/{random:2}.exe\"",
        )
        .replace("malbox-{plugin}", "t{index}")
        .replace("Malbox Guest Plugin {plugin} (TCP {port})", "fw{port}");
        let t = Template::parse("default", &random, Path::new("/x")).unwrap();
        let p = with_plugins(&t, GuestPlatform::Windows, &["a", "b", "c", "d"]);
        let files: std::collections::BTreeSet<_> =
            p.plugins.iter().map(|s| s.file.to_lowercase()).collect();
        assert_eq!(files.len(), 4);

        let fixed = variant(
            "file             = \"C:/ProgramData/malbox/plugins/{plugin}/{plugin}.exe\"",
            "file             = { from = \"fixed\", value = \"C:/apps/agent.exe\" }",
        );
        let err = Template::parse("default", &fixed, Path::new("/x")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "guest profile default: slot file resolves to the same value for plugins p0 and p1; use {plugin}, {index} or a random token"
        );
    }

    #[test]
    fn add_plugins_keeps_existing_ports() {
        let t = builtin();
        let mut p = with_plugins(&t, GuestPlatform::Linux, &["a", "b"]);
        let before = p.plugins.clone();
        p.plugins.retain(|s| s.name != "a");
        p.add_plugins(&["b".to_string(), "c".to_string(), "a".to_string()])
            .unwrap();
        assert_eq!(p.plugin("b"), before.iter().find(|s| s.name == "b"));
        assert_eq!(
            (p.plugin("c").unwrap().index, p.plugin("c").unwrap().port),
            (2, 50053)
        );
        assert_eq!(
            (p.plugin("a").unwrap().index, p.plugin("a").unwrap().port),
            (3, 50054)
        );
    }

    #[test]
    fn store_loads_operator_files_and_builtin_default() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path());
        assert_eq!(store.load("default").unwrap().name(), "default");
        assert!(matches!(
            store.load("custom"),
            Err(ProfileError::NotFound { .. })
        ));
        std::fs::write(dir.path().join("words.txt"), "# names\nalpha\n\n beta \n").unwrap();
        let text = variant("name = \"default\"", "name = \"custom\"")
            .replace(
                "[vars]",
                "[vars]\nw = { from = \"wordlist\", list = \"words.txt\" }",
            )
            .replace(
                "user             = \"sandbox\"",
                "user             = \"{w}\"",
            );
        std::fs::write(dir.path().join("custom.toml"), &text).unwrap();
        let p = store
            .load("custom")
            .unwrap()
            .instantiate(GuestPlatform::Linux, "m", 5)
            .unwrap();
        assert!(
            ["alpha", "beta"].contains(&p.user.name.as_str()),
            "{}",
            p.user.name
        );
        std::fs::write(
            dir.path().join("bad.toml"),
            variant("name = \"default\"", "name = \"other\""),
        )
        .unwrap();
        assert!(
            store
                .load("bad")
                .unwrap_err()
                .to_string()
                .contains("file stem")
        );
    }
}
