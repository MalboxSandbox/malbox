//! Permissions: what a principal may do.

use std::fmt;
use std::str::FromStr;

/// A single capability checked per route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, utoipa::ToSchema)]
#[schema(description = "A permission name. \
    `task:read`: list and read tasks, samples, reports, search and the event stream. \
    `task:create`: submit samples and change the visibility of your own tasks. \
    `task:control`: cancel, rescan and reprioritize tasks you own. \
    `task:all`: see and change every task regardless of owner and visibility. \
    `artifact:download`: download artifact content. \
    `search:admin`: administer the search index. \
    `recipe:write`: create recipes and change your own. \
    `recipe:manage`: read, change and delete every recipe. \
    `transform:manage`: create, change and delete transforms. \
    `identify:manage`: change identification sources and run test identifications. \
    `machine:manage`: manage images, machines and snapshots. \
    `user:manage`: administer user accounts and registration requests. \
    `audit:read`: read the audit log. \
    `plugin:manage`: install, update and remove plugins, which can build and run code on the daemon host. \
    `log:read`: read the logs of a task's jobs. \
    `indicator:lookup`: look up indicators with the indicator connectors and refresh their enrichment; sends indicator values to third-party services. \
    `hunt:write`: create hunts, run them and change your own. \
    `hunt:manage`: read, run and change every hunt. \
    `network:live`: submit samples on network routes that reach the internet.")]
#[non_exhaustive]
pub enum Permission {
    /// List and read tasks, samples, reports and search results.
    #[schema(rename = "task:read")]
    TaskRead,
    /// Submit tasks.
    #[schema(rename = "task:create")]
    TaskCreate,
    /// Cancel, rescan and annotate tasks.
    #[schema(rename = "task:control")]
    TaskControl,
    /// See and control every task regardless of owner and visibility.
    #[schema(rename = "task:all")]
    TaskAll,
    /// Download artifact contents.
    #[schema(rename = "artifact:download")]
    ArtifactDownload,
    /// Administer the search index.
    #[schema(rename = "search:admin")]
    SearchAdmin,
    /// Create recipes and edit one's own.
    #[schema(rename = "recipe:write")]
    RecipeWrite,
    /// Read and edit every recipe.
    #[schema(rename = "recipe:manage")]
    RecipeManage,
    /// Create, edit and delete transforms.
    #[schema(rename = "transform:manage")]
    TransformManage,
    /// Edit identification rules and configuration.
    #[schema(rename = "identify:manage")]
    IdentifyManage,
    /// Manage images, machines and snapshots.
    #[schema(rename = "machine:manage")]
    MachineManage,
    /// Administer user accounts.
    #[schema(rename = "user:manage")]
    UserManage,
    /// Read the audit log.
    #[schema(rename = "audit:read")]
    AuditRead,
    /// Install, update and remove plugins and refresh registries.
    #[schema(rename = "plugin:manage")]
    PluginManage,
    /// Read the logs of a task's jobs.
    #[schema(rename = "log:read")]
    LogRead,
    /// Look up indicators with the indicator connectors and refresh their
    /// enrichment; sends indicator values to third-party services.
    #[schema(rename = "indicator:lookup")]
    IndicatorLookup,
    /// Create hunts, run them and change one's own.
    #[schema(rename = "hunt:write")]
    HuntWrite,
    /// Read, run and change every hunt.
    #[schema(rename = "hunt:manage")]
    HuntManage,
    /// Submit samples on network routes that reach the internet.
    #[schema(rename = "network:live")]
    NetworkLive,
}

impl Permission {
    /// Every permission, in declaration order.
    pub const ALL: [Permission; 19] = [
        Permission::TaskRead,
        Permission::TaskCreate,
        Permission::TaskControl,
        Permission::TaskAll,
        Permission::ArtifactDownload,
        Permission::SearchAdmin,
        Permission::RecipeWrite,
        Permission::RecipeManage,
        Permission::TransformManage,
        Permission::IdentifyManage,
        Permission::MachineManage,
        Permission::UserManage,
        Permission::AuditRead,
        Permission::PluginManage,
        Permission::LogRead,
        Permission::IndicatorLookup,
        Permission::HuntWrite,
        Permission::HuntManage,
        Permission::NetworkLive,
    ];

    /// The wire string of the permission, e.g. `task:read`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Permission::TaskRead => "task:read",
            Permission::TaskCreate => "task:create",
            Permission::TaskControl => "task:control",
            Permission::TaskAll => "task:all",
            Permission::ArtifactDownload => "artifact:download",
            Permission::SearchAdmin => "search:admin",
            Permission::RecipeWrite => "recipe:write",
            Permission::RecipeManage => "recipe:manage",
            Permission::TransformManage => "transform:manage",
            Permission::IdentifyManage => "identify:manage",
            Permission::MachineManage => "machine:manage",
            Permission::UserManage => "user:manage",
            Permission::AuditRead => "audit:read",
            Permission::PluginManage => "plugin:manage",
            Permission::LogRead => "log:read",
            Permission::IndicatorLookup => "indicator:lookup",
            Permission::HuntWrite => "hunt:write",
            Permission::HuntManage => "hunt:manage",
            Permission::NetworkLive => "network:live",
        }
    }

    /// The bit of this permission in a [`PermissionSet`]: `1 << discriminant`.
    #[expect(
        clippy::as_conversions,
        reason = "reading the discriminant of a fieldless enum is lossless; From is not const"
    )]
    const fn bit(self) -> u32 {
        1 << (self as u32)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A string that names no [`Permission`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown permission `{0}`")]
pub struct UnknownPermissionError(pub String);

impl FromStr for Permission {
    type Err = UnknownPermissionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Permission::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| UnknownPermissionError(s.to_owned()))
    }
}

/// A set of [`Permission`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PermissionSet(u32);

impl PermissionSet {
    /// The set holding no permission.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The set holding every permission.
    pub fn all() -> Self {
        Permission::ALL.into_iter().collect()
    }

    /// Whether `p` is in the set.
    pub fn contains(self, p: Permission) -> bool {
        self.0 & p.bit() != 0
    }

    /// Adds `p` to the set.
    pub fn insert(&mut self, p: Permission) {
        self.0 |= p.bit();
    }

    /// Permissions in either set.
    #[must_use]
    pub fn union(self, o: Self) -> Self {
        Self(self.0 | o.0)
    }

    /// Permissions in both sets.
    #[must_use]
    pub fn intersection(self, o: Self) -> Self {
        Self(self.0 & o.0)
    }

    /// Whether every permission of `self` is also in `o`.
    pub fn is_subset(self, o: Self) -> bool {
        self.0 & !o.0 == 0
    }

    /// The permissions of the set, in declaration order.
    pub fn iter(self) -> impl Iterator<Item = Permission> {
        Permission::ALL
            .into_iter()
            .filter(move |p| self.contains(*p))
    }
}

impl FromIterator<Permission> for PermissionSet {
    fn from_iter<I: IntoIterator<Item = Permission>>(iter: I) -> Self {
        let mut set = Self::empty();
        for p in iter {
            set.insert(p);
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip() {
        for p in Permission::ALL {
            assert_eq!(p.as_str().parse::<Permission>(), Ok(p));
            assert_eq!(p.to_string(), p.as_str());
        }
        assert_eq!(
            "task:delete".parse::<Permission>(),
            Err(UnknownPermissionError("task:delete".to_owned()))
        );
        assert!("Task:Read".parse::<Permission>().is_err());
    }

    #[test]
    fn bits_follow_declaration_order() {
        for (i, p) in Permission::ALL.into_iter().enumerate() {
            assert_eq!(p.bit(), 1 << i);
        }
    }

    #[test]
    fn set_operations() {
        let a: PermissionSet = [Permission::TaskRead, Permission::TaskCreate]
            .into_iter()
            .collect();
        let b: PermissionSet = [Permission::TaskCreate, Permission::AuditRead]
            .into_iter()
            .collect();

        let union = a.union(b);
        assert_eq!(
            union.iter().collect::<Vec<_>>(),
            [
                Permission::TaskRead,
                Permission::TaskCreate,
                Permission::AuditRead
            ]
        );
        assert_eq!(
            a.intersection(b).iter().collect::<Vec<_>>(),
            [Permission::TaskCreate]
        );

        assert!(a.is_subset(union));
        assert!(!union.is_subset(a));
        assert!(!a.is_subset(b));
        assert!(PermissionSet::empty().is_subset(a));
        assert!(a.is_subset(a));

        assert!(a.contains(Permission::TaskRead));
        assert!(!a.contains(Permission::AuditRead));
        assert_eq!(PermissionSet::default(), PermissionSet::empty());
    }

    #[test]
    fn all_contains_everything() {
        let all = PermissionSet::all();
        assert_eq!(all.iter().count(), Permission::ALL.len());
        assert!(Permission::ALL.into_iter().all(|p| all.contains(p)));
        assert_eq!(PermissionSet::empty().iter().count(), 0);
    }
}
