//! Stock detonation packages embedded in the binary (see `stock/packages/`).

/// Windows packages as `(name, TOML)`.
pub(crate) const WINDOWS: &[(&str, &str)] = &[
    ("exe", include_str!("../../stock/packages/windows/exe.toml")),
    ("dll", include_str!("../../stock/packages/windows/dll.toml")),
    ("msi", include_str!("../../stock/packages/windows/msi.toml")),
    (
        "powershell",
        include_str!("../../stock/packages/windows/powershell.toml"),
    ),
    (
        "wscript",
        include_str!("../../stock/packages/windows/wscript.toml"),
    ),
    (
        "batch",
        include_str!("../../stock/packages/windows/batch.toml"),
    ),
    ("hta", include_str!("../../stock/packages/windows/hta.toml")),
    (
        "open",
        include_str!("../../stock/packages/windows/open.toml"),
    ),
];

/// Linux packages as `(name, TOML)`.
pub(crate) const LINUX: &[(&str, &str)] = &[
    ("elf", include_str!("../../stock/packages/linux/elf.toml")),
    (
        "shell",
        include_str!("../../stock/packages/linux/shell.toml"),
    ),
    (
        "python",
        include_str!("../../stock/packages/linux/python.toml"),
    ),
    ("open", include_str!("../../stock/packages/linux/open.toml")),
];
