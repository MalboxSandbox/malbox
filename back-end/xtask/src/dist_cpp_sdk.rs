//! Build and package the C++ plugin SDK distribution.
//!
//! Produces a self-contained directory at `crates/malbox-plugin-sdk-cpp/dist-linux/`
//! (or `dist-windows/` for Windows targets) containing the static library,
//! C/C++ headers, and CMake config files. `--quiet` builds the library with
//! the SDK's `quiet` feature into `dist-<os>-quiet/`, whose CMake target
//! defines `MALBOX_QUIET` for its consumers. The quiet library is built with
//! host paths remapped to neutral ones, so plugins linked against it pass
//! guest build preset binary validation.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Target {
    Linux,
    Windows,
}

impl Target {
    pub(crate) fn rust_target(self) -> &'static str {
        match self {
            Target::Linux => "x86_64-unknown-linux-gnu",
            Target::Windows => "x86_64-pc-windows-gnu",
        }
    }

    fn codegen_rust_target(self) -> &'static str {
        match self {
            Target::Linux => "x86_64-unknown-linux-musl",
            Target::Windows => "x86_64-pc-windows-gnu",
        }
    }

    fn lib_name(self) -> &'static str {
        match self {
            Target::Linux => "libmalbox_plugin_sdk_cpp.a",
            Target::Windows => "malbox_plugin_sdk_cpp.lib",
        }
    }

    fn codegen_bin_name(self) -> &'static str {
        match self {
            Target::Linux => "malbox-codegen",
            Target::Windows => "malbox-codegen.exe",
        }
    }

    fn dist_dir_name(self, quiet: bool) -> &'static str {
        match (self, quiet) {
            (Target::Linux, false) => "dist-linux",
            (Target::Windows, false) => "dist-windows",
            (Target::Linux, true) => "dist-linux-quiet",
            (Target::Windows, true) => "dist-windows-quiet",
        }
    }
}

pub fn run() {
    let target = parse_target();
    let quiet = env::args().any(|a| a == "--quiet");

    let root = workspace_root();
    let sdk_crate = root.join("crates/malbox-plugin-sdk-cpp");
    let dist = sdk_crate.join(target.dist_dir_name(quiet));
    // Quiet builds turn tracing off; a separate target dir keeps them from
    // invalidating the regular build's cache.
    let target_dir = if quiet {
        root.join("target/quiet")
    } else {
        root.join("target")
    };

    // Clean previous dist
    let _ = fs::remove_dir_all(&dist);

    // Step 1: cargo build --release -p malbox-plugin-sdk-cpp [--target ...]
    let rust_target = target.rust_target();
    println!("Building malbox-plugin-sdk-cpp (release, {rust_target})...");

    let mut cargo_args = vec!["build", "--release", "-p", "malbox-plugin-sdk-cpp"];
    match (target, quiet) {
        (Target::Windows, quiet) => cargo_args.extend([
            "--target",
            rust_target,
            "--no-default-features",
            "--features",
            if quiet { "guest,quiet" } else { "guest" },
        ]),
        (Target::Linux, true) => cargo_args.extend(["--features", "quiet"]),
        (Target::Linux, false) => {}
    }

    let mut sdk_build = Command::new("cargo");
    sdk_build
        .args(&cargo_args)
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(&root);
    if quiet {
        sdk_build.env(
            "CARGO_ENCODED_RUSTFLAGS",
            quiet_rustflags(&root, &target_dir, rust_target).join("\x1f"),
        );
    }
    run_cmd(&mut sdk_build);

    let codegen_target = target.codegen_rust_target();
    println!("Building malbox-codegen (release, {codegen_target})...");

    run_cmd(
        Command::new("cargo")
            .args([
                "build",
                "--release",
                "-p",
                "malbox-codegen",
                "--target",
                codegen_target,
            ])
            .current_dir(&root),
    );

    // Step 2: Assemble dist/

    // dist/include/malbox_plugin.h
    let include_dst = dist.join("include");
    fs::create_dir_all(&include_dst)
        .unwrap_or_else(|e| panic!("failed to create `{}`: {e}", include_dst.display()));

    let header_src = sdk_crate.join("generated/malbox_plugin.h");
    copy_file(&header_src, &include_dst.join("malbox_plugin.h"));

    // dist/include/malbox/*.hpp
    let malbox_hpp_dst = include_dst.join("malbox");
    copy_dir_glob(&sdk_crate.join("include/malbox"), "hpp", &malbox_hpp_dst);

    // dist/lib/<libname>
    let lib_dst = dist.join("lib");
    fs::create_dir_all(&lib_dst)
        .unwrap_or_else(|e| panic!("failed to create `{}`: {e}", lib_dst.display()));

    // Rust puts output under target/<triple>/release/ for cross builds,
    // and target/<triple>/release/ for native builds too (because .cargo/config.toml
    // sets [build] target = "x86_64-unknown-linux-gnu").
    let lib_src = target_dir
        .join(rust_target)
        .join("release")
        .join(target.lib_name());

    // For windows-gnu, cargo produces a .a file, not .lib
    let lib_src = if target == Target::Windows && !lib_src.exists() {
        target_dir
            .join(rust_target)
            .join("release")
            .join("libmalbox_plugin_sdk_cpp.a")
    } else {
        lib_src
    };

    copy_file(&lib_src, &lib_dst.join(lib_src.file_name().unwrap()));

    // dist/cmake/*.cmake
    let cmake_dst = dist.join("cmake");
    copy_dir_glob(&sdk_crate.join("cmake"), "cmake", &cmake_dst);
    stamp_package_version(&root, &cmake_dst.join("MalboxPluginSDKConfigVersion.cmake"));
    if quiet {
        mark_quiet(&cmake_dst.join("MalboxPluginSDKTargets.cmake"));
    }

    // For Windows, also copy the MinGW toolchain file
    if target == Target::Windows {
        let toolchain_src = sdk_crate.join("cmake/mingw-w64-x86_64.cmake");
        if toolchain_src.exists() {
            copy_file(&toolchain_src, &cmake_dst.join("mingw-w64-x86_64.cmake"));
        }
    }

    // dist/bin/malbox-codegen
    let bin_dst = dist.join("bin");
    fs::create_dir_all(&bin_dst)
        .unwrap_or_else(|e| panic!("failed to create `{}`: {e}", bin_dst.display()));

    let codegen_src = root
        .join("target")
        .join(codegen_target)
        .join("release")
        .join(target.codegen_bin_name());

    copy_file(&codegen_src, &bin_dst.join(target.codegen_bin_name()));

    println!("Done! Distribution assembled at: {}", dist.display());
}

/// Make the imported target define `MALBOX_QUIET`, which compiles the
/// `MALBOX_LOG_*` macros out of the plugin.
fn mark_quiet(targets: &Path) {
    let mut text = fs::read_to_string(targets)
        .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", targets.display()));
    text.push_str(
        "\n# Quiet distribution: no log calls in the plugin binary.\n\
         set_property(TARGET MalboxPluginSDK::MalboxPluginSDK APPEND PROPERTY\n    \
         INTERFACE_COMPILE_DEFINITIONS MALBOX_QUIET\n)\n",
    );
    fs::write(targets, text)
        .unwrap_or_else(|e| panic!("failed to write `{}`: {e}", targets.display()));
}

pub(crate) fn parse_target() -> Target {
    let args: Vec<String> = env::args().collect();
    for (i, arg) in args.iter().enumerate() {
        if arg == "--target"
            && let Some(val) = args.get(i + 1)
        {
            return match val.as_str() {
                "windows" => Target::Windows,
                "linux" => Target::Linux,
                other => {
                    eprintln!("error: unknown target `{other}` (expected: linux, windows)");
                    std::process::exit(1);
                }
            };
        }
    }
    Target::Linux
}

pub(crate) fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is xtask/, so workspace root is one level up.
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest_dir)
        .parent()
        .expect("xtask manifest dir has no parent")
        .to_path_buf()
}

/// Rustflags of the quiet build: the flags cargo would otherwise take from
/// the environment (`CARGO_ENCODED_RUSTFLAGS` replaces them all) followed by
/// `--remap-path-prefix` flags that map the cargo registry and git
/// checkouts, the Rust sysroot, the workspace, the target dir, the local
/// packages' build-script output dirs and the relative workspace-member
/// paths cargo passes to rustc onto neutral paths. Rustflags from cargo
/// config files are not carried over; the repository's config sets none.
fn quiet_rustflags(root: &Path, target_dir: &Path, triple: &str) -> Vec<String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run `cargo metadata`: {e}"));
    if !output.status.success() {
        eprintln!(
            "`cargo metadata` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::process::exit(output.status.code().unwrap_or(1));
    }
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata prints JSON");
    let workspace = metadata["workspace_root"]
        .as_str()
        .map_or_else(|| root.to_path_buf(), PathBuf::from);
    let packages: Vec<(&str, &Path)> = metadata["packages"]
        .as_array()
        .expect("cargo metadata lists packages")
        .iter()
        .filter_map(|p| {
            let name = p["name"].as_str()?;
            let dir = Path::new(p["manifest_path"].as_str()?).parent()?;
            Some((name, dir))
        })
        .collect();

    let mut pairs: Vec<(PathBuf, String)> = vec![
        (workspace.clone(), "/w".to_string()),
        (target_dir.to_path_buf(), "/o".to_string()),
    ];
    if let Some(home) = cargo_home() {
        pairs.push((home.join("registry/src"), "/r".to_string()));
        pairs.push((home.join("git/checkouts"), "/g".to_string()));
    }
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run `rustc --print sysroot`: {e}"));
    let sysroot = String::from_utf8_lossy(&sysroot.stdout).trim().to_string();
    if !sysroot.is_empty() {
        pairs.push((PathBuf::from(sysroot), "/t".to_string()));
    }
    let build = target_dir.join(triple).join("release").join("build");
    for (i, (name, dir)) in packages.iter().enumerate() {
        // `build/<name>-<hash>/out`; a longer name sharing the prefix sorts
        // after this one and wins.
        pairs.push((build.join(name), format!("/o/b{i}")));
        // Cargo passes workspace members to rustc relative to the root.
        if let Ok(relative) = dir.strip_prefix(&workspace)
            && !relative.as_os_str().is_empty()
        {
            pairs.push((relative.to_path_buf(), format!("/s{i}")));
        }
    }
    // rustc applies the last matching flag: longest prefixes last.
    pairs.sort_by_key(|(dir, _)| dir.as_os_str().len());

    let mut flags = inherited_rustflags(triple);
    flags.extend(
        pairs
            .into_iter()
            .map(|(dir, to)| format!("--remap-path-prefix={}={to}", dir.display())),
    );
    flags
}

/// The rustflags cargo would take from the environment for `triple`, in
/// cargo's order of precedence (the first source set wins).
fn inherited_rustflags(triple: &str) -> Vec<String> {
    let set = |var: &str| env::var(var).ok().filter(|v| !v.trim().is_empty());
    if let Some(encoded) = set("CARGO_ENCODED_RUSTFLAGS") {
        return encoded.split('\x1f').map(String::from).collect();
    }
    let target_var = format!(
        "CARGO_TARGET_{}_RUSTFLAGS",
        triple.to_uppercase().replace(['-', '.'], "_")
    );
    ["RUSTFLAGS", target_var.as_str(), "CARGO_BUILD_RUSTFLAGS"]
        .into_iter()
        .find_map(set)
        .map(|flags| flags.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// `$CARGO_HOME`, else `$HOME/.cargo`.
fn cargo_home() -> Option<PathBuf> {
    env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cargo"))
        })
}

pub(crate) fn run_cmd(cmd: &mut Command) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to run `{cmd:?}`: {e}"));
    if !status.success() {
        eprintln!("command `{cmd:?}` failed with status {status}");
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// Rewrite `set(PACKAGE_VERSION "...")` in the shipped CMake version file with
/// the workspace version of `malbox-plugin-sdk-cpp`, so `find_package`
/// compatibility follows the single product version.
fn stamp_package_version(root: &Path, version_file: &Path) {
    let output = Command::new("cargo")
        .args(["pkgid", "-p", "malbox-plugin-sdk-cpp"])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run `cargo pkgid`: {e}"));
    if !output.status.success() {
        eprintln!(
            "`cargo pkgid -p malbox-plugin-sdk-cpp` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::process::exit(output.status.code().unwrap_or(1));
    }
    // e.g. `path+file:///…/crates/malbox-plugin-sdk-cpp#0.1.0` or `…#name@0.1.0`.
    let pkgid = String::from_utf8_lossy(&output.stdout);
    let version = pkgid
        .trim()
        .rsplit(['#', '@'])
        .next()
        .expect("rsplit yields at least one item");

    let contents = fs::read_to_string(version_file)
        .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", version_file.display()));
    let stamped: String = contents
        .lines()
        .map(|line| {
            if line.starts_with("set(PACKAGE_VERSION ") {
                format!("set(PACKAGE_VERSION \"{version}\")\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    fs::write(version_file, stamped)
        .unwrap_or_else(|e| panic!("failed to write `{}`: {e}", version_file.display()));
}

pub(crate) fn copy_file(src: &Path, dst: &Path) {
    fs::copy(src, dst).unwrap_or_else(|e| {
        panic!(
            "failed to copy `{}` -> `{}`: {e}",
            src.display(),
            dst.display()
        )
    });
}

fn copy_dir_glob(src_dir: &Path, extension: &str, dst_dir: &Path) {
    fs::create_dir_all(dst_dir)
        .unwrap_or_else(|e| panic!("failed to create dir `{}`: {e}", dst_dir.display()));

    for entry in fs::read_dir(src_dir)
        .unwrap_or_else(|e| panic!("failed to read dir `{}`: {e}", src_dir.display()))
    {
        let entry = entry.expect("failed to read dir entry");
        let path = entry.path();
        if path.is_file()
            && let Some(ext) = path.extension()
            && ext == extension
        {
            copy_file(&path, &dst_dir.join(path.file_name().unwrap()));
        }
    }
}
