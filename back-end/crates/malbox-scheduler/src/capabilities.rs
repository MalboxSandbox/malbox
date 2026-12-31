//! Process creator capabilities: what a process creator guarantees, what a
//! detonation package needs from it, and the checks that keep the two in step.

use std::collections::BTreeSet;

use malbox_plugin_core::manifest::DetonatorCapability;

use crate::package::{CapabilityNeed, NeedReason, merge_plugins};
use crate::routing::{PluginChoice, RoutingTable};
use crate::session::detonator::{AGENT, CreatorKind, EXEC};

/// A set of launch capabilities.
pub(crate) type Capabilities = BTreeSet<DetonatorCapability>;

/// Everything: what the guest agent's own process creator provides.
pub(crate) fn agent() -> Capabilities {
    Capabilities::from([
        DetonatorCapability::Suspend,
        DetonatorCapability::Pid,
        DetonatorCapability::Exit,
        DetonatorCapability::Kill,
    ])
}

/// What a process creator plugin of `kind` provides: the capabilities it
/// declares, plus those its kind always has (the process id for guest
/// plugins, exits and kills too for helper plugins).
pub(crate) fn of_kind(kind: &CreatorKind, declared: &Capabilities) -> Capabilities {
    let inherent: &[DetonatorCapability] = match kind {
        CreatorKind::Helper(_) => &[
            DetonatorCapability::Pid,
            DetonatorCapability::Exit,
            DetonatorCapability::Kill,
        ],
        CreatorKind::Guest => &[DetonatorCapability::Pid],
        CreatorKind::Host => &[],
    };
    declared.iter().chain(inherent).copied().collect()
}

/// The capabilities of built-in process creator `name` and how messages
/// name it. Plain exec guarantees nothing (it reports a process id only
/// through some guest channels). `None` for a plugin name.
pub(crate) fn builtin(name: &str) -> Option<(Capabilities, String)> {
    match name {
        AGENT => Some((agent(), AGENT.to_string())),
        EXEC => Some((Capabilities::new(), EXEC.to_string())),
        _ => None,
    }
}

/// The first of `needs` that `have` lacks. A plugin running the detonation
/// applies no package rules, so with one (`controlled`) only `requires`
/// counts.
pub(crate) fn unmet<'a>(
    needs: &'a [CapabilityNeed],
    have: &Capabilities,
    controlled: Controlled,
) -> Option<&'a CapabilityNeed> {
    needs.iter().find(|need| {
        let counts =
            !(controlled == Controlled::Yes && matches!(need.because, NeedReason::Rule { .. }));
        counts && !have.contains(&need.capability)
    })
}

/// Whether a plugin runs the detonation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Controlled {
    /// A plugin runs it; package rules apply only if it runs the package.
    Yes,
    /// The built-in sequence applies the package's rules.
    No,
}

impl Controlled {
    /// `Yes` when `choice` has a plugin running the detonation.
    pub(crate) fn of(choice: &PluginChoice) -> Self {
        if choice.runner.is_some() {
            Self::Yes
        } else {
            Self::No
        }
    }
}

/// Why process creator `creator` cannot start package `package`.
pub(crate) fn refusal(creator: &str, package: &str, need: &CapabilityNeed) -> String {
    format!(
        "process creator {creator} does not provide {}, which detonation package {package} needs ({})",
        need.capability, need.because
    )
}

/// What the configured plugin lists get wrong for the detonation packages.
#[derive(Debug, Default)]
pub(crate) struct Audit {
    /// Packages whose own plugin list names several runners or process
    /// creators, or whose own process creator lacks a capability they
    /// need: the file contradicts itself.
    pub(crate) errors: Vec<String>,
    /// Packages naming a plugin that is not installed or cannot take part,
    /// and detonation profiles whose plugin list is invalid, alone or with
    /// a package, or gives a package a process creator lacking a
    /// capability it needs; such detonations fail unless a submission
    /// lists plugins that work.
    pub(crate) warnings: Vec<String>,
}

/// Check every package's plugin list and its own process creator, every
/// profile's plugin list, and each profile with each package of its
/// platform. Unregistered creators are left to the detonation, which
/// reports them.
pub(crate) fn audit(routing: &RoutingTable, default_creator: &str) -> Audit {
    let mut audit = Audit::default();
    let mut valid_profiles = Vec::new();
    for profile in routing.profiles() {
        match routing.check_plugins(&profile.plugins) {
            Ok(_) => valid_profiles.push(profile),
            Err(msg) => audit
                .warnings
                .push(format!("detonation profile {}: {msg}", profile.name)),
        }
    }
    for package in routing.packages().all() {
        let platform = package.platform.as_str();
        let own = match routing.check_plugins(&package.plugins) {
            Ok(own) => own,
            Err(e) => {
                let msg = format!("detonation package {platform}/{}: {e}", package.name);
                if e.contradicts_itself() {
                    audit.errors.push(msg);
                } else {
                    audit.warnings.push(msg);
                }
                continue;
            }
        };
        if let Some(creator) = own.creator.as_deref()
            && let Some((have, label)) = routing.creator_capabilities(creator)
            && let Some(need) = unmet(&package.needs, &have, Controlled::of(&own))
        {
            audit.errors.push(format!(
                "detonation package {platform}/{}: {}",
                package.name,
                refusal(&label, &package.name, need)
            ));
            continue;
        }
        for profile in valid_profiles
            .iter()
            .filter(|p| p.platform == package.platform)
        {
            let merged = merge_plugins(&profile.plugins, &package.plugins);
            let choice = match routing.check_plugins(&merged) {
                Ok(choice) => choice,
                Err(msg) => {
                    audit.warnings.push(format!(
                        "detonation profile {} with detonation package {platform}/{}: {msg}",
                        profile.name, package.name
                    ));
                    continue;
                }
            };
            let creator = choice.creator.as_deref().unwrap_or(default_creator);
            if let Some((have, label)) = routing.creator_capabilities(creator)
                && let Some(need) = unmet(&package.needs, &have, Controlled::of(&choice))
            {
                audit.warnings.push(format!(
                    "detonation profile {} with detonation package {platform}/{}: {}; such detonations fail unless the submission lists a process creator that provides it",
                    profile.name,
                    package.name,
                    refusal(&label, &package.name, need)
                ));
            }
        }
    }
    audit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn need(capability: DetonatorCapability, because: NeedReason) -> CapabilityNeed {
        CapabilityNeed {
            capability,
            because,
        }
    }

    #[test]
    fn runners_lift_only_the_needs_of_rules() {
        let exit = need(
            DetonatorCapability::Exit,
            NeedReason::Rule {
                index: 0,
                event: "process.exit",
            },
        );
        let suspend = need(DetonatorCapability::Suspend, NeedReason::Requires);
        let needs = [exit, suspend];
        let none = Capabilities::new();
        assert_eq!(unmet(&needs, &none, Controlled::No), Some(&exit));
        assert_eq!(unmet(&needs, &none, Controlled::Yes), Some(&suspend));
        assert_eq!(unmet(&needs, &agent(), Controlled::No), None);
    }

    #[test]
    fn only_the_agent_and_exec_are_built_in() {
        assert_eq!(builtin(AGENT).map(|(f, _)| f), Some(agent()));
        assert_eq!(builtin(EXEC).map(|(f, _)| f), Some(Capabilities::new()));
        assert_eq!(builtin("auto"), None);
        assert_eq!(builtin("some-plugin"), None);
    }

    fn profile(name: &str, plugins: &[&str]) -> crate::routing::DetonationProfile {
        crate::routing::DetonationProfile {
            name: name.into(),
            accepts: crate::routing::anchored(".*").expect("valid regex"),
            platform: malbox_database::repositories::machinery::MachinePlatform::Linux,
            arch: None,
            snapshot: None,
            tags: vec![],
            guest_plugins: vec![],
            timeout: std::time::Duration::from_mins(1),
            plugins: plugins.iter().map(|p| (*p).to_string()).collect(),
            route: None,
        }
    }

    #[test]
    fn audit_rejects_self_contradicting_packages_and_warns_about_profiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("linux")).expect("mkdir");
        let watch = "\n[launch]\nargv = [\"{sample}\"]\n\n[[on]]\nevent = \"process.exit\"\ndo = [\"stop\"]\n";
        std::fs::write(
            dir.path().join("linux/own.toml"),
            format!("plugins = [\"malbox.exec\"]\n{watch}"),
        )
        .expect("write");
        std::fs::write(dir.path().join("linux/plain.toml"), watch).expect("write");
        std::fs::write(
            dir.path().join("linux/two.toml"),
            format!("plugins = [\"malbox.exec\", \"malbox.agent\"]\n{watch}"),
        )
        .expect("write");
        std::fs::write(
            dir.path().join("linux/missing.toml"),
            format!("plugins = [\"gone\"]\n{watch}"),
        )
        .expect("write");
        let packages = crate::package::PackageSet::load(dir.path()).expect("valid packages");
        let routing = RoutingTable::new(
            Vec::new(),
            std::collections::BTreeMap::new(),
            vec![
                profile("lx", &[]),
                profile("lx-exec", &[EXEC]),
                profile("lx-both", &[EXEC, AGENT]),
                profile("lx-ghost", &["ghost"]),
            ],
        )
        .with_packages(std::sync::Arc::new(packages));

        let audit = audit(&routing, AGENT);
        assert_eq!(
            audit.errors,
            [
                "detonation package linux/own: process creator malbox.exec does not provide exit, which detonation package own needs (rule 0 reacts to process.exit)",
                "detonation package linux/two: several plugins create the sample process: malbox.exec, malbox.agent",
            ]
        );
        assert_eq!(
            audit.warnings[..3],
            [
                "detonation profile lx-both: several plugins create the sample process: malbox.exec, malbox.agent",
                "detonation profile lx-ghost: unknown plugin 'ghost'",
                "detonation package linux/missing: unknown plugin 'gone'",
            ],
        );
        assert_eq!(audit.warnings.len(), 4, "{:?}", audit.warnings);
        assert!(
            audit.warnings[3].starts_with(
                "detonation profile lx-exec with detonation package linux/plain: process creator malbox.exec does not provide exit"
            ),
            "{}",
            audit.warnings[3]
        );
    }
}
