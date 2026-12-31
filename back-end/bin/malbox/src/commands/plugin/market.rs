//! Printing marketplace and installed plugins, whether the daemon or this
//! host's registries supplied them.

use crate::api::marketplace::{MarketplacePlugin, PluginDetail, Registry, Release};
use crate::output::format::{self, Brand, INDENT, Tone};
use crate::output::page::Page;
use crate::output::table::{Detail, Table};
use crate::output::text::{age, plural};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const INSTALLED: &str = "\u{25cf}";
const UPDATE: &str = "\u{2191}";
const AVAILABLE: &str = "\u{25cb}";

/// Whether a listed plugin is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallState {
    NotInstalled,
    Current,
    /// Installed, with a newer release available.
    Outdated,
}

impl InstallState {
    pub(super) fn of(plugin: &MarketplacePlugin) -> Self {
        match plugin.installed {
            None => Self::NotInstalled,
            Some(_) if plugin.update_available => Self::Outdated,
            Some(_) => Self::Current,
        }
    }
}

/// What `plugin browse` was asked for.
#[derive(Debug)]
pub(super) struct Filter {
    pub(super) query: Option<String>,
    /// `host` or `guest`.
    pub(super) kind: Option<&'static str>,
    pub(super) registry: Option<String>,
    pub(super) updates: bool,
    pub(super) not_installed: bool,
}

impl Filter {
    /// Whether a plugin in this install state is listed.
    pub(super) fn admits(&self, state: InstallState) -> bool {
        (!self.updates || state == InstallState::Outdated)
            && (!self.not_installed || state == InstallState::NotInstalled)
    }

    fn is_empty(&self) -> bool {
        self.query.is_none()
            && self.kind.is_none()
            && self.registry.is_none()
            && !self.updates
            && !self.not_installed
    }
}

/// An installed plugin: as the daemon loaded it, or as the lockfile and
/// `plugin.toml` describe it.
#[derive(Serialize, Deserialize, Debug)]
pub(super) struct LoadedPlugin {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) plugin_type: String,
    pub(super) description: Option<String>,
    pub(super) api: Option<String>,
    pub(super) runtime: Option<String>,
    pub(super) capabilities: Option<Value>,
    #[serde(default)]
    pub(super) parameters: BTreeMap<String, Parameter>,
    /// How it was installed; only known on the daemon's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) install: Option<InstallRecord>,
}

/// A parameter a task may set.
#[derive(Serialize, Deserialize, Debug)]
pub(super) struct Parameter {
    #[serde(rename = "type")]
    kind: String,
    default: Value,
    description: Option<String>,
}

/// The lockfile's record of an install.
#[derive(Serialize, Deserialize, Debug)]
pub(super) struct InstallRecord {
    /// What updates follow, such as `branch main`.
    pub(super) pin: String,
    /// Registry name, `direct` or `local`.
    pub(super) source: String,
    pub(super) installed_at: String,
    pub(super) commit: Option<String>,
    /// Whether this malbox can load the plugin.
    pub(super) compatible: bool,
}

/// Prints the marketplace, one table per registry.
pub(super) fn print(plugins: &[MarketplacePlugin], registries: &[Registry], filter: &Filter) {
    for problem in registries.iter().flat_map(|r| &r.problems) {
        format::warn(problem);
    }
    if plugins.is_empty() {
        if filter.is_empty() {
            format::empty_with_hint(
                "The marketplace is empty.",
                "malbox plugin registry refresh",
            );
        } else if filter.updates {
            format::note("Every installed plugin is up to date.");
        } else {
            format::empty_with_hint("No plugin matches.", "malbox plugin browse lists all");
        }
        return;
    }
    let mut first = true;
    for registry in registries {
        let listed: Vec<&MarketplacePlugin> = plugins
            .iter()
            .filter(|p| p.registry == registry.name)
            .collect();
        if listed.is_empty() {
            continue;
        }
        if !std::mem::take(&mut first) {
            println!();
        }
        let installed = listed.iter().filter(|p| p.installed.is_some()).count();
        let mut facts = format!("{}, {installed} installed", plural(listed.len(), "plugin"));
        if let Some(at) = &registry.fetched_at {
            let _ = write!(facts, ", fetched {}", age(at));
        }
        println!(
            "{INDENT}{}   {}\n",
            Brand::accent().bold().apply_to(&registry.name),
            Brand::dim().apply_to(facts)
        );
        let mut table = Table::new(&["", "NAME", "TYPE", "LATEST", "INSTALLED", "SUMMARY"]);
        for column in [0, 1, 3] {
            table.pin(column);
        }
        for p in listed {
            table.row([
                symbol(InstallState::of(p)),
                p.name.clone(),
                p.plugin_type.clone(),
                latest(p.latest.as_ref()),
                p.installed
                    .as_ref()
                    .map_or_else(|| "-".into(), |i| i.pin.clone()),
                p.description.clone(),
            ]);
        }
        table.print();
    }
    eprintln!();
    format::note(format!(
        "{INSTALLED} installed   {UPDATE} update available   {AVAILABLE} not installed"
    ));
    format::hint("malbox plugin show <name>");
}

/// The colored symbol of an install state.
pub(super) fn symbol(state: InstallState) -> String {
    let (symbol, style) = match state {
        InstallState::Outdated => (UPDATE, Brand::warning()),
        InstallState::Current => (INSTALLED, Brand::success()),
        InstallState::NotInstalled => (AVAILABLE, Brand::dim()),
    };
    style.apply_to(symbol).to_string()
}

/// The version an install would pick.
pub(super) fn latest(release: Option<&Release>) -> String {
    match release {
        None => "unreleased".into(),
        Some(r) if !r.compatible => format!("{} (API {})", r.version, r.api),
        Some(r) => r.version.clone(),
    }
}

/// Prints the installed plugins.
pub(super) fn print_loaded(plugins: &[LoadedPlugin]) {
    if plugins.is_empty() {
        format::empty_with_hint("No plugins installed.", "malbox plugin browse");
        return;
    }
    let recorded = plugins.iter().any(|p| p.install.is_some());
    let mut table = if recorded {
        Table::new(&["NAME", "VERSION", "TYPE", "API", "FROM", "SUMMARY"])
    } else {
        Table::new(&["NAME", "VERSION", "TYPE", "API", "RUNTIME", "SUMMARY"])
    };
    table.pin(0);
    let mut plugins: Vec<&LoadedPlugin> = plugins.iter().collect();
    plugins.sort_unstable_by_key(|p| p.name.as_str());
    for p in &plugins {
        let install = p.install.as_ref();
        let api = p.api.as_deref().unwrap_or("?");
        table.row([
            p.name.clone(),
            install.map_or_else(|| p.version.clone(), |i| i.pin.clone()),
            p.plugin_type.clone(),
            if install.is_some_and(|i| !i.compatible) {
                Tone::Bad.label(api)
            } else {
                api.to_owned()
            },
            if recorded {
                install.map_or_else(|| "untracked".into(), |i| i.source.clone())
            } else {
                p.runtime.clone().unwrap_or_else(|| "native".into())
            },
            p.description.clone().unwrap_or_default(),
        ]);
    }
    table.print();
    let broken: Vec<&str> = plugins
        .iter()
        .filter(|p| p.install.as_ref().is_some_and(|i| !i.compatible))
        .map(|p| p.name.as_str())
        .collect();
    if !broken.is_empty() {
        format::warn(format!(
            "Built for a plugin API this malbox cannot load: {}",
            broken.join(", ")
        ));
        format::hint("malbox plugin update --local");
    }
}

/// Everything known about the plugin `name`.
pub(super) fn plugin_page(
    name: &str,
    installed: Option<&LoadedPlugin>,
    listed: &[PluginDetail],
) -> Page {
    let mut page = Page::new();
    let mut detail = Detail::new();
    detail.field("Plugin", console::style(name).bold());
    let market = listed.first().map(|d| &d.plugin);
    detail.field_opt(
        "Summary",
        market
            .map(|m| m.description.as_str())
            .or_else(|| installed.and_then(|i| i.description.as_deref())),
    );
    detail.field_opt(
        "Type",
        market
            .map(|m| m.plugin_type.as_str())
            .or_else(|| installed.map(|i| i.plugin_type.as_str())),
    );
    let installed_version = market
        .and_then(|m| m.installed.as_ref())
        .map(|i| (i.version.as_str(), i.pin.as_str()))
        .or_else(|| installed.map(|i| (i.version.as_str(), i.version.as_str())));
    match installed_version {
        Some((version, pin)) => {
            let mut text = Tone::Good.label(pin);
            if !pin.contains(version) {
                let _ = write!(text, " ({version})");
            }
            if market.is_some_and(|m| m.update_available) {
                let _ = write!(text, "  {}", Brand::warning().apply_to("update available"));
            }
            detail.field("Installed", text);
        }
        None => {
            detail.field("Installed", Tone::Muted.label("no"));
        }
    }
    if let Some(record) = installed.and_then(|i| i.install.as_ref()) {
        detail
            .field("Installed from", &record.source)
            .field("Installed at", &record.installed_at)
            .field_opt("Commit", record.commit.as_deref());
    }
    let capabilities = installed
        .and_then(|i| i.capabilities.as_ref())
        .or_else(|| {
            market
                .and_then(|m| m.latest.as_ref())
                .and_then(|r| r.capabilities.as_ref())
        })
        .and_then(capabilities);
    detail.field_opt("Permissions", capabilities);
    if let Some(m) = market {
        detail
            .field_list("Authors", &m.authors)
            .field_opt("License", m.license.as_deref())
            .field_list("Categories", &m.categories)
            .field_list("Keywords", &m.keywords)
            .field_opt("Homepage", m.homepage.as_deref())
            .field("Repository", &m.repository)
            .field("Official", if m.official { "yes" } else { "no" });
    }
    let registries: Vec<String> = listed.iter().map(|d| d.plugin.registry.clone()).collect();
    detail.field_list("Registry", &registries);
    page.detail(&detail);

    if let Some(parameters) = installed.map(|i| &i.parameters).filter(|p| !p.is_empty()) {
        page.section("Parameters");
        let mut table = Table::new(&["NAME", "TYPE", "DEFAULT", "DESCRIPTION"]);
        // Names and defaults are copied into --param.
        table.pin(0);
        table.pin(2);
        for (name, p) in parameters {
            table.row([
                name.clone(),
                p.kind.clone(),
                p.default.to_string(),
                p.description.clone().unwrap_or_default(),
            ]);
        }
        page.table(&table);
        page.hint(format!(
            "malbox submit <file> --param {name}.<name>=<value>"
        ));
    }
    for d in listed {
        if listed.len() > 1 {
            add_releases(&mut page, d, &format!("Releases in {}", d.plugin.registry));
        } else {
            add_releases(&mut page, d, "Releases");
        }
    }
    if installed_version.is_none() {
        page.blank();
        let unreleased = market.is_some_and(|m| m.latest.is_none());
        let branch = if unreleased { " --branch main" } else { "" };
        page.hint(format!("malbox plugin install {name}{branch}"));
    }
    page
}

fn add_releases(page: &mut Page, d: &PluginDetail, title: &str) {
    if !d.requires.is_empty() {
        page.section("Works with");
        let mut table = Table::new(&["PLUGIN", "VERSION", "STATE"]);
        for dep in &d.requires {
            table.row([
                dep.name.clone(),
                dep.version.clone(),
                match &dep.unmet {
                    Some(reason) => Tone::Waiting.label(reason),
                    None => Tone::Good.label("installed"),
                },
            ]);
        }
        page.table(&table);
    }
    page.section(title);
    if d.releases.is_empty() {
        page.line(format!("{INDENT}None yet; it installs from a branch."));
        return;
    }
    let mut table = Table::new(&["VERSION", "API", "RUNTIME", "BUILD", "PLATFORMS", "NOTE"]);
    table.pin(0);
    for r in &d.releases {
        let note = match &r.yanked {
            Some(reason) => Tone::Bad.label(format!("withdrawn: {reason}")),
            None if !r.compatible => Tone::Bad.label("needs another malbox version"),
            None if !r.installable => Tone::Waiting.label("no archive for the daemon's host"),
            None => String::new(),
        };
        table.row([
            r.version.clone(),
            r.api.clone(),
            r.runtime.clone(),
            if r.provenance == "none" {
                "unverified".into()
            } else {
                "verified".into()
            },
            r.targets.join(", "),
            note,
        ]);
    }
    page.table(&table);
}

/// What a WASM plugin is allowed to do, one grant per line.
pub(super) fn capabilities(value: &Value) -> Option<String> {
    let list = |key: &str| {
        let items: Vec<&str> = value[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        (!items.is_empty()).then(|| items.join(", "))
    };
    let mut grants = Vec::new();
    grants.extend(list("egress").map(|hosts| format!("connects to {hosts}")));
    grants.extend(list("secrets").map(|names| format!("reads secrets {names}")));
    if value["sample"] == true {
        grants.push("reads the sample".into());
    }
    grants.extend(list("rate").map(|rates| format!("limited to {rates}")));
    (!grants.is_empty()).then(|| grants.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn capabilities_name_every_grant() {
        let grants = capabilities(&json!({
            "sample": true, "egress": ["api.example:443"], "secrets": ["key"], "rate": ["30/min"],
        }));
        assert_eq!(
            grants.as_deref(),
            Some(
                "connects to api.example:443\nreads secrets key\nreads the sample\nlimited to 30/min"
            )
        );
        assert_eq!(capabilities(&json!({"sample": false, "egress": []})), None);
    }
}
