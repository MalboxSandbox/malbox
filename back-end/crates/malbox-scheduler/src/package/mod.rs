//! Detonation packages: how a detonated sample is started inside the guest.
//!
//! A package is a TOML file (see [`PackageSet`]); [`resolve`] turns the
//! package chosen for a detonation, its parameters and the submission's
//! overrides into the [`LaunchSpec`] a process creator executes.

use malbox_database::repositories::machinery::MachinePlatform;
use malbox_guest::launch::LaunchSpec;

use crate::params::{kind_name, value_matches};
use crate::plan::DetonationRequest;

mod set;
mod stock;
mod template;

pub use set::{Action, CapabilityNeed, LaunchTemplate, NeedReason, Package, PackageSet, Rule};
pub use template::{Vars, render, render_argv};

pub(crate) use template::scalar_text;

/// Longest guest file name (before the extension is appended).
const MAX_NAME_CHARS: usize = 100;

/// What a launch is resolved from.
#[derive(Debug, Clone, Copy)]
pub struct LaunchInputs<'a> {
    /// Guest platform of the leased machine.
    pub platform: &'a MachinePlatform,
    /// Identified type of the detonated artifact.
    pub artifact_type: &'a str,
    /// Guest path of the sample: `/`-separated relative to the guest sample
    /// dir, or the native absolute path when `sample_root` is set.
    pub target: &'a str,
    /// Native absolute directory the sample was placed in by the detonation's
    /// guest profile names; `None` is the guest sample dir (relative staging).
    pub sample_root: Option<&'a str>,
    /// The detonation request with the submission's launch overrides.
    pub request: &'a DetonationRequest,
}

/// A fully resolved launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    /// Name of the package the launch was resolved from.
    pub package: String,
    /// Plugins taking part: the request's, then the package's not already
    /// listed.
    pub plugins: Vec<String>,
    /// Steps run before the launch, templates rendered.
    pub prepare: Vec<Action>,
    /// The process to start.
    pub spec: LaunchSpec,
    /// Event rules; their action templates are rendered per event with
    /// `vars` plus the event's fields.
    pub rules: Vec<Rule>,
    /// Capabilities the process creator must provide (rule needs only count
    /// when the package runs the detonation).
    pub needs: Vec<CapabilityNeed>,
    /// The package variables the templates were rendered with.
    pub vars: Vars,
}

/// `first`, then every name of `then` not already present, in order.
pub(crate) fn merge_plugins(first: &[String], then: &[String]) -> Vec<String> {
    let mut merged = first.to_vec();
    for name in then {
        if !merged.contains(name) {
            merged.push(name.clone());
        }
    }
    merged
}

/// `target` as the guest writes it: `\`-separated on Windows.
pub(crate) fn guest_form(platform: &MachinePlatform, target: &str) -> String {
    match platform {
        MachinePlatform::Windows => target.replace('/', "\\"),
        MachinePlatform::Linux => target.to_string(),
    }
}

/// Resolve the launch of one detonation: pick the package (the request's,
/// else the platform default for the artifact type), overlay its parameter
/// defaults with the request's values and render its templates.
///
/// # Errors
///
/// A message for an unknown package, an undeclared or mistyped parameter,
/// or a template that does not render.
pub fn resolve(set: &PackageSet, inputs: &LaunchInputs<'_>) -> Result<LaunchPlan, String> {
    let platform = inputs.platform;
    let request = inputs.request;
    let package = match request.package.as_deref() {
        Some(name) => set
            .get(platform, name)
            .ok_or_else(|| format!("unknown package {name} for {}", platform.as_str()))?,
        None => set.default_for(platform, inputs.artifact_type),
    };

    let sample = guest_form(platform, inputs.target);
    let mut vars = Vars::default();
    vars.set(
        "sample_name",
        inputs
            .target
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(inputs.target),
    );
    vars.set("sample", sample);
    for (key, parameter) in &package.parameters {
        let default = serde_json::to_value(&parameter.default)
            .map_err(|e| format!("parameter {key}: {e}"))?;
        vars.set_json(key, &default);
    }
    for (key, value) in &request.package_params {
        let Some(parameter) = package.parameters.get(key) else {
            if request.package.is_none() {
                // Meant for the package another type defaults to.
                continue;
            }
            return Err(format!("package {} has no parameter {key}", package.name));
        };
        if !value_matches(parameter.kind, value) {
            return Err(format!(
                "parameter {key} must be {}",
                kind_name(parameter.kind)
            ));
        }
        vars.set_json(key, value);
    }

    let launch = &package.launch;
    let cwd = match &request.cwd {
        Some(cwd) => Some(cwd.clone()),
        None => launch
            .cwd
            .as_deref()
            .map(|cwd| render(cwd, &vars))
            .transpose()?,
    };
    let (cwd, from_cwd) = launch_location(inputs, cwd)?;
    let mut launch_vars = vars.clone();
    launch_vars.set("sample", guest_form(platform, &from_cwd));
    let mut argv = render_argv(&launch.argv, &launch_vars)?;
    if launch.append_args {
        argv.extend(request.args.iter().cloned());
    }
    let mut env = std::collections::BTreeMap::new();
    for (key, value) in &launch.env {
        env.insert(key.clone(), render(value, &launch_vars)?);
    }
    env.extend(request.env.iter().map(|(k, v)| (k.clone(), v.clone())));

    let prepare = package
        .prepare
        .iter()
        .map(|action| match action {
            Action::Exec { argv, timeout_secs } => Ok(Action::Exec {
                argv: render_argv(argv, &vars)?,
                timeout_secs: *timeout_secs,
            }),
            other => Ok(other.clone()),
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok(LaunchPlan {
        package: package.name.clone(),
        plugins: merge_plugins(&request.plugins, &package.plugins),
        prepare,
        spec: {
            let mut spec = LaunchSpec::new(argv);
            spec.cwd = cwd;
            spec.env = env;
            spec.sample = Some(from_cwd);
            spec
        },
        rules: package.rules.clone(),
        needs: package.needs.clone(),
        vars,
    })
}

/// The launch's working directory and the sample path it names, for a
/// `cwd` from the request or package.
fn launch_location(
    inputs: &LaunchInputs<'_>,
    cwd: Option<String>,
) -> Result<(Option<String>, String), String> {
    let platform = inputs.platform;
    // The sample has an absolute path: the launch names it that way and runs
    // in the sample root unless told otherwise.
    if let Some(root) = inputs.sample_root {
        let cwd = match cwd {
            None => root.trim_end_matches(['/', '\\']).to_string(),
            Some(cwd) if is_rooted(&cwd) => guest_form(platform, &cwd),
            Some(cwd) => guest_join(platform, root, &cwd),
        };
        return Ok((Some(cwd), inputs.target.to_string()));
    }
    // The launch runs in `cwd`: name the sample from there. Prepare steps and
    // rules run in the sample dir and keep `vars`.
    let depth = cwd.as_deref().map(cwd_depth).transpose()?.unwrap_or(0);
    let from_cwd = format!("{}{}", "../".repeat(depth), inputs.target);
    Ok((cwd.map(|cwd| guest_form(platform, &cwd)), from_cwd))
}

/// Whether `path` is absolute in either guest form.
fn is_rooted(path: &str) -> bool {
    path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':')
}

/// `relative` (`/`-separated) below the native guest directory `root`.
pub(crate) fn guest_join(platform: &MachinePlatform, root: &str, relative: &str) -> String {
    let root = root.trim_end_matches(['/', '\\']);
    match platform {
        MachinePlatform::Windows => format!("{root}\\{}", relative.replace('/', "\\")),
        MachinePlatform::Linux => format!("{root}/{relative}"),
    }
}

/// Directory levels of the working directory `cwd` below the guest sample
/// dir.
///
/// # Errors
///
/// When `cwd` is absolute or leaves the sample dir: `{sample}` and the
/// sample's own path are only known relative to the sample dir.
pub(crate) fn cwd_depth(cwd: &str) -> Result<usize, String> {
    const OUTSIDE: &str = "cwd must be a relative path inside the sample directory";
    let rooted = cwd.starts_with(['/', '\\']) || cwd.as_bytes().get(1) == Some(&b':');
    if rooted {
        return Err(OUTSIDE.to_string());
    }
    let mut depth = 0_usize;
    for part in cwd.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return Err(OUTSIDE.to_string()),
            _ => depth += 1,
        }
    }
    Ok(depth)
}

/// The argv a plain guest exec runs for `argv`, where `sample` is the
/// `/`-separated sample path relative to the launch's working directory.
/// When `argv[0]` is the sample itself it goes through the platform shell
/// (`cmd.exe /c` on Windows, its further arguments escaped so cmd passes
/// them on as they are; on Linux `sh`, which also makes the sample
/// executable); any other argv is run as it is.
pub(crate) fn exec_argv(platform: &MachinePlatform, sample: &str, argv: &[String]) -> Vec<String> {
    let sample = guest_form(platform, sample);
    match argv.split_first() {
        Some((first, rest)) if *first == sample => match platform {
            MachinePlatform::Windows => ["cmd.exe", "/c", first.as_str()]
                .into_iter()
                .map(str::to_string)
                .chain(rest.iter().map(|arg| cmd_escape(arg)))
                .collect(),
            MachinePlatform::Linux => {
                // A relative sample runs from the working directory. The
                // path goes in as `$0`, so the shell never parses it.
                let path = if sample.starts_with('/') {
                    sample
                } else {
                    format!("./{sample}")
                };
                [
                    "sh".to_string(),
                    "-c".to_string(),
                    "chmod +x \"$0\" && exec \"$0\" \"$@\"".to_string(),
                    path,
                ]
                .into_iter()
                .chain(rest.iter().cloned())
                .collect()
            }
        },
        _ => argv.to_vec(),
    }
}

/// `arg` with cmd.exe's special characters caret-escaped. An argument with
/// whitespace or a quote is left alone: it is passed quoted, and cmd takes
/// carets inside quotes literally.
fn cmd_escape(arg: &str) -> String {
    if arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut escaped = String::with_capacity(arg.len());
    for c in arg.chars() {
        if matches!(c, '^' | '&' | '|' | '<' | '>' | '(' | ')' | '%' | '!') {
            escaped.push('^');
        }
        escaped.push(c);
    }
    escaped
}

/// Replace characters outside `[A-Za-z0-9._-]` with `_` and truncate to 100
/// characters. An empty name stays empty.
pub fn sanitize_file_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_NAME_CHARS)
        .collect()
}

/// Most directory levels of an artifact name kept in its guest path.
const MAX_GUEST_COMPONENTS: usize = 8;

/// Longest guest path (before the appended extension); leading directories
/// are dropped to fit, the file name is always kept.
const MAX_GUEST_PATH_CHARS: usize = 160;

/// Path the sample gets inside the guest sample dir, `/`-separated: the
/// artifact name split on `/` and `\`, without components made only of dots,
/// each sanitised, the last 8 kept and leading ones dropped until the path
/// fits in 160 chars (or the first 16 hex chars of its SHA-256 when nothing
/// remains), plus `extension` (the canonical extension of its type, with
/// the dot) on the last component when missing.
pub(crate) fn guest_relative_path(
    name: Option<&str>,
    sha256: &str,
    extension: Option<&str>,
) -> String {
    // Sanitising maps nothing to `.`, so filtering afterwards also drops
    // components that were dots-only (or empty) before it. Sanitised
    // components are ASCII: byte length equals char count.
    let parts: Vec<String> = name
        .unwrap_or_default()
        .split(['/', '\\'])
        .map(sanitize_file_name)
        .filter(|c| !c.chars().all(|ch| ch == '.'))
        .collect();
    let mut keep = parts.len().saturating_sub(MAX_GUEST_COMPONENTS);
    let mut len = parts[keep..].iter().map(|p| p.len() + 1).sum::<usize>();
    while len > MAX_GUEST_PATH_CHARS + 1 && keep + 1 < parts.len() {
        len -= parts[keep].len() + 1;
        keep += 1;
    }
    let mut out = parts[keep..].join("/");
    if out.is_empty() {
        out = sha256.chars().take(16).collect();
    }
    if let Some(ext) = extension
        && !out
            .to_ascii_lowercase()
            .ends_with(&ext.to_ascii_lowercase())
    {
        out.push_str(ext);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> DetonationRequest {
        DetonationRequest {
            profile: "p".into(),
            platform: None,
            arch: None,
            machine_id: None,
            snapshot_id: None,
            snapshot_name: None,
            tags: vec![],
            guest_plugins: vec![],
            timeout_secs: 60,
            package: None,
            package_params: std::collections::BTreeMap::new(),
            args: vec![],
            cwd: None,
            env: std::collections::BTreeMap::new(),
            plugins: vec![],
            route: "drop".into(),
        }
    }

    fn plan(
        platform: &MachinePlatform,
        artifact_type: &str,
        request: &DetonationRequest,
    ) -> Result<LaunchPlan, String> {
        resolve(
            &PackageSet::stock(),
            &LaunchInputs {
                platform,
                artifact_type,
                target: "dir/s.bin",
                sample_root: None,
                request,
            },
        )
    }

    fn argv(platform: &MachinePlatform, artifact_type: &str) -> Vec<String> {
        plan(platform, artifact_type, &request())
            .expect("stock package resolves")
            .spec
            .argv
    }

    #[test]
    fn stock_packages_resolve_by_artifact_type() {
        let win = MachinePlatform::Windows;
        let linux = MachinePlatform::Linux;
        let s = "dir\\s.bin";
        for t in ["pe32", "pe64", "dotnet"] {
            assert_eq!(argv(&win, &format!("executable/windows/{t}")), [s]);
        }
        for t in ["dll32", "dll64"] {
            assert_eq!(
                argv(&win, &format!("executable/windows/{t}")),
                ["rundll32.exe", "dir\\s.bin,DllMain"]
            );
        }
        assert_eq!(
            argv(&win, "installer/windows/msi"),
            ["msiexec.exe", "/i", s, "/quiet"]
        );
        assert_eq!(
            argv(&win, "code/powershell"),
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                s
            ]
        );
        assert_eq!(argv(&win, "code/javascript"), ["wscript.exe", s]);
        assert_eq!(argv(&win, "code/vbs"), ["wscript.exe", s]);
        assert_eq!(argv(&win, "code/batch"), ["cmd.exe", "/c", s]);
        assert_eq!(argv(&win, "code/hta"), ["mshta.exe", s]);
        assert_eq!(
            argv(&win, "document/pdf"),
            ["cmd.exe", "/c", "start", "", s]
        );

        assert_eq!(argv(&linux, "executable/linux/elf64"), ["dir/s.bin"]);
        assert_eq!(argv(&linux, "code/shell"), ["sh", "dir/s.bin"]);
        assert_eq!(argv(&linux, "code/python"), ["python3", "dir/s.bin"]);
        assert_eq!(argv(&linux, "document/pdf"), ["xdg-open", "dir/s.bin"]);
    }

    #[test]
    fn resolved_plan_names_package_and_sample() {
        let p = plan(&MachinePlatform::Linux, "code/shell", &request()).unwrap();
        assert_eq!(p.package, "shell");
        assert_eq!(p.spec.sample.as_deref(), Some("dir/s.bin"));
        assert!(!p.spec.suspended);
        assert_eq!(p.plugins, Vec::<String>::new());
        assert_eq!(render("{sample_name}", &p.vars).unwrap(), "s.bin");
    }

    #[test]
    fn requested_package_overrides_the_type_default() {
        let mut r = request();
        r.package = Some("exe".into());
        let p = plan(&MachinePlatform::Windows, "text/plain", &r).unwrap();
        assert_eq!(p.spec.argv, ["dir\\s.bin"]);
    }

    #[test]
    fn absolute_sample_root_sets_sample_and_cwd() {
        let root = "C:\\Users\\u\\Downloads";
        let target = guest_join(&MachinePlatform::Windows, root, "inv.exe");
        let p = resolve(
            &PackageSet::stock(),
            &LaunchInputs {
                platform: &MachinePlatform::Windows,
                artifact_type: "executable/windows/pe64",
                target: &target,
                sample_root: Some(root),
                request: &request(),
            },
        )
        .unwrap();
        assert_eq!(p.spec.argv, ["C:\\Users\\u\\Downloads\\inv.exe"]);
        assert_eq!(p.spec.cwd.as_deref(), Some(root));
        assert_eq!(p.spec.sample.as_deref(), Some(target.as_str()));
        assert_eq!(render("{sample_name}", &p.vars).unwrap(), "inv.exe");
    }

    #[test]
    fn relative_package_cwd_joins_the_sample_root() {
        let mut r = request();
        r.cwd = Some("work/sub".into());
        let p = resolve(
            &PackageSet::stock(),
            &LaunchInputs {
                platform: &MachinePlatform::Linux,
                artifact_type: "code/shell",
                target: "/home/u/s.sh",
                sample_root: Some("/home/u/"),
                request: &r,
            },
        )
        .unwrap();
        assert_eq!(p.spec.cwd.as_deref(), Some("/home/u/work/sub"));
        assert_eq!(p.spec.argv, ["sh", "/home/u/s.sh"]);
        assert_eq!(
            exec_argv(
                &MachinePlatform::Linux,
                "/home/u/s.sh",
                &["/home/u/s.sh".into()]
            ),
            [
                "sh",
                "-c",
                "chmod +x \"$0\" && exec \"$0\" \"$@\"",
                "/home/u/s.sh"
            ]
        );
    }

    #[test]
    fn package_parameters_overlay_defaults() {
        let mut r = request();
        r.package_params.insert("function".into(), json!("Run"));
        let p = plan(&MachinePlatform::Windows, "executable/windows/dll64", &r).unwrap();
        assert_eq!(p.spec.argv, ["rundll32.exe", "dir\\s.bin,Run"]);
    }

    #[test]
    fn submission_overrides_reach_the_spec() {
        let mut r = request();
        r.args = vec!["--flag".into(), "v".into()];
        r.cwd = Some("work".into());
        r.env.insert("K".into(), "V".into());
        r.plugins = vec!["clicker".into(), "malbox.exec".into()];
        let p = plan(&MachinePlatform::Linux, "code/shell", &r).unwrap();
        assert_eq!(p.spec.argv, ["sh", "../dir/s.bin", "--flag", "v"]);
        assert_eq!(p.spec.cwd.as_deref(), Some("work"));
        assert_eq!(p.spec.sample.as_deref(), Some("../dir/s.bin"));
        assert_eq!(p.spec.env.get("K").map(String::as_str), Some("V"));
        assert_eq!(p.plugins, ["clicker", "malbox.exec"]);
    }

    #[test]
    fn unknown_package_and_parameter_are_errors() {
        let mut r = request();
        r.package = Some("msi".into());
        assert_eq!(
            plan(&MachinePlatform::Linux, "code/shell", &r).unwrap_err(),
            "unknown package msi for linux"
        );
        let mut r = request();
        r.package = Some("elf".into());
        assert!(plan(&MachinePlatform::Windows, "x", &r).is_err());

        let mut r = request();
        r.package = Some("exe".into());
        r.package_params.insert("function".into(), json!("Run"));
        assert_eq!(
            plan(&MachinePlatform::Windows, "executable/windows/pe32", &r).unwrap_err(),
            "package exe has no parameter function"
        );
        // Without a named package it may be meant for another type's default.
        let mut r = request();
        r.package_params.insert("function".into(), json!("Run"));
        let p = plan(&MachinePlatform::Windows, "executable/windows/pe32", &r).unwrap();
        assert_eq!(p.spec.argv, ["dir\\s.bin"]);
        let mut r = request();
        r.package_params.insert("function".into(), json!(3));
        assert_eq!(
            plan(&MachinePlatform::Windows, "executable/windows/dll32", &r).unwrap_err(),
            "parameter function must be string"
        );
    }

    #[test]
    fn exec_wraps_a_sample_that_is_the_program() {
        let win = MachinePlatform::Windows;
        let linux = MachinePlatform::Linux;
        assert_eq!(
            exec_argv(&win, "dir/s.bin", &argv(&win, "executable/windows/pe32")),
            ["cmd.exe", "/c", "dir\\s.bin"]
        );
        assert_eq!(
            exec_argv(
                &linux,
                "dir/s.bin",
                &["dir/s.bin".to_string(), "--x".to_string()]
            ),
            [
                "sh",
                "-c",
                "chmod +x \"$0\" && exec \"$0\" \"$@\"",
                "./dir/s.bin",
                "--x"
            ]
        );
        // The shell gets the path as data: spaces and metacharacters stay.
        let odd = "/home/u/My Files/$(x);s.bin";
        assert_eq!(
            exec_argv(&linux, odd, &[odd.to_string(), "a b".to_string()]),
            [
                "sh",
                "-c",
                "chmod +x \"$0\" && exec \"$0\" \"$@\"",
                odd,
                "a b"
            ]
        );
        let other = argv(&linux, "code/python");
        assert_eq!(exec_argv(&linux, "dir/s.bin", &other), other);
        assert_eq!(exec_argv(&linux, "dir/s.bin", &[]), Vec::<String>::new());
        assert_eq!(
            exec_argv(
                &win,
                "dir/s.bin",
                &["dir\\s.bin", "a&b", "%TEMP%", "two words"].map(String::from)
            ),
            [
                "cmd.exe",
                "/c",
                "dir\\s.bin",
                "a^&b",
                "^%TEMP^%",
                "two words"
            ]
        );
    }

    #[test]
    fn cwd_moves_the_sample_path_and_must_stay_inside() {
        let mut r = request();
        r.cwd = Some("a\\b".into());
        let p = plan(&MachinePlatform::Windows, "executable/windows/pe32", &r).unwrap();
        assert_eq!(p.spec.argv, ["..\\..\\dir\\s.bin"]);
        assert_eq!(p.spec.cwd.as_deref(), Some("a\\b"));
        assert_eq!(
            exec_argv(&MachinePlatform::Windows, "../../dir/s.bin", &p.spec.argv),
            ["cmd.exe", "/c", "..\\..\\dir\\s.bin"]
        );
        // Prepare steps and rules still run in the sample dir.
        assert_eq!(render("{sample}", &p.vars).unwrap(), "dir\\s.bin");
        for bad in ["/tmp", "C:\\Users", "\\x", "a/../../b"] {
            r.cwd = Some(bad.into());
            assert_eq!(
                plan(&MachinePlatform::Windows, "executable/windows/pe32", &r).unwrap_err(),
                "cwd must be a relative path inside the sample directory",
                "{bad}"
            );
        }
    }

    #[test]
    fn guest_name_sanitises_and_appends_extension() {
        assert_eq!(
            guest_relative_path(Some("my file (1)"), "abc", Some(".exe")),
            "my_file__1_.exe"
        );
        assert_eq!(
            guest_relative_path(Some("dir/sub\\a b.exe"), "abc", None),
            "dir/sub/a_b.exe"
        );
    }

    #[test]
    fn guest_path_drops_traversal_and_keeps_last_components() {
        assert_eq!(
            guest_relative_path(Some("../../x/./y.exe"), "abc", None),
            "x/y.exe"
        );
        assert_eq!(
            guest_relative_path(Some("1/2/3/4/5/6/7/8/9/f.bin"), "abc", None),
            "3/4/5/6/7/8/9/f.bin"
        );
    }

    #[test]
    fn guest_path_drops_dot_only_components() {
        assert_eq!(
            guest_relative_path(Some("a/.../b.exe"), "abc", None),
            "a/b.exe"
        );
    }

    #[test]
    fn guest_path_caps_length_keeping_file_name() {
        let dir = "d".repeat(100);
        let file = format!("{}.bin", "f".repeat(96));
        let name = format!("{}/{file}", vec![dir; 7].join("/"));
        let out = guest_relative_path(Some(&name), "abc", Some(".exe"));
        assert!(out.len() <= MAX_GUEST_PATH_CHARS + ".exe".len(), "{out}");
        assert!(out.ends_with(&format!("{file}.exe")), "{out}");
    }

    #[test]
    fn guest_name_keeps_existing_extension_case_insensitive() {
        assert_eq!(
            guest_relative_path(Some("SETUP.EXE"), "abc", Some(".exe")),
            "SETUP.EXE"
        );
    }

    #[test]
    fn guest_name_falls_back_to_sha() {
        let sha = "0123456789abcdef0123456789abcdef";
        assert_eq!(guest_relative_path(None, sha, None), "0123456789abcdef");
        assert_eq!(
            guest_relative_path(Some("/./.."), sha, Some(".sh")),
            "0123456789abcdef.sh"
        );
    }

    #[test]
    fn guest_name_truncates() {
        let long = "a".repeat(150);
        let out = guest_relative_path(Some(&long), "abc", None);
        assert_eq!(out.len(), 100);
    }

    #[test]
    fn sanitize_keeps_empty() {
        assert_eq!(sanitize_file_name(""), "");
        assert_eq!(sanitize_file_name("a/b\\c"), "a_b_c");
    }
}
