//! Build and package the C++ plugin SDK distribution.
//!
//! Produces a self-contained directory at `crates/malbox-plugin-sdk-cpp/dist/`
//! (or `dist-windows/` for Windows targets) containing the static library,
//! C/C++ headers, and CMake config files.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Target {
    Linux,
    Windows,
}

impl Target {
    fn rust_target(self) -> &'static str {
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

    fn dist_dir_name(self) -> &'static str {
        match self {
            Target::Linux => "dist-linux",
            Target::Windows => "dist-windows",
        }
    }
}

pub fn run() {
    let target = parse_target();

    let root = workspace_root();
    let sdk_crate = root.join("crates/malbox-plugin-sdk-cpp");
    let dist = sdk_crate.join(target.dist_dir_name());

    // Clean previous dist
    let _ = fs::remove_dir_all(&dist);

    // Step 1: cargo build --release -p malbox-plugin-sdk-cpp [--target ...]
    let rust_target = target.rust_target();
    println!("Building malbox-plugin-sdk-cpp (release, {rust_target})...");

    let mut cargo_args = vec!["build", "--release", "-p", "malbox-plugin-sdk-cpp"];
    if target == Target::Windows {
        cargo_args.extend([
            "--target",
            rust_target,
            "--no-default-features",
            "--features",
            "guest",
        ]);
    }

    run_cmd(Command::new("cargo").args(&cargo_args).current_dir(&root));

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
    let lib_src = root
        .join("target")
        .join(rust_target)
        .join("release")
        .join(target.lib_name());

    // For windows-gnu, cargo produces a .a file, not .lib
    let lib_src = if target == Target::Windows && !lib_src.exists() {
        root.join("target")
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

fn parse_target() -> Target {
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

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is xtask/, so workspace root is one level up.
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest_dir)
        .parent()
        .expect("xtask manifest dir has no parent")
        .to_path_buf()
}

fn run_cmd(cmd: &mut Command) {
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

fn copy_file(src: &Path, dst: &Path) {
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
