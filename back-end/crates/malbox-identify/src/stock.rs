//! Stock identification content embedded in the binary (see `stock/`).

/// Ordered stock mapping rows.
pub(crate) const MAPPINGS: &str = include_str!("../stock/mappings.toml");
/// AL4's `custom.yara`, compiled in the `stock` namespace.
pub(crate) const RULES: &str = include_str!("../stock/rules/al4.yar");
/// AL4's `custom.magic`.
pub(crate) const MAGIC: &str = include_str!("../stock/magic/al4.magic");
/// Magika label to type map.
pub(crate) const MAGIKA: &str = include_str!("../stock/magika.toml");
/// Untrusted MIME type fallbacks.
pub(crate) const UNTRUSTED: &str = include_str!("../stock/untrusted.toml");
/// Canonical extensions per type.
pub(crate) const TYPES: &str = include_str!("../stock/types.toml");

/// Name the stock YARA file is listed under.
pub(crate) const RULES_NAME: &str = "al4.yar";
/// Name the stock magic file is listed under.
pub(crate) const MAGIC_NAME: &str = "al4.magic";
