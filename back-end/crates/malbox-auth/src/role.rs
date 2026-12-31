//! Built-in roles: named bundles of permissions.

use std::fmt;
use std::str::FromStr;

use crate::permission::{Permission, PermissionSet};

/// A built-in role. Each role holds every permission of the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, utoipa::ToSchema)]
#[schema(
    rename_all = "lowercase",
    description = "A built-in role name; names are case-sensitive. Each role holds every \
        permission of the one before it. `viewer`: `task:read`. `submitter`: adds \
        `task:create`. `analyst`: adds `task:control`, `artifact:download`, \
        `recipe:write`, `log:read`, `indicator:lookup`, `hunt:write` and `network:live`. \
        `operator`: adds \
        `recipe:manage`, `transform:manage`, `identify:manage`, `machine:manage`, \
        `search:admin` and `hunt:manage`. `admin`: every permission."
)]
#[non_exhaustive]
pub enum Role {
    /// Reads tasks.
    Viewer,
    /// Reads and submits tasks.
    Submitter,
    /// Also controls tasks, downloads artifacts, writes recipes and hunts, and
    /// detonates with internet access.
    Analyst,
    /// Also manages recipes, transforms, identification, machines, search and hunts.
    Operator,
    /// Holds every permission.
    Admin,
}

impl Role {
    /// Every role, from least to most privileged.
    pub const ALL: [Role; 5] = [
        Role::Viewer,
        Role::Submitter,
        Role::Analyst,
        Role::Operator,
        Role::Admin,
    ];

    /// The wire string of the role, e.g. `analyst`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Submitter => "submitter",
            Role::Analyst => "analyst",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    /// The permissions the role grants.
    pub fn permissions(self) -> PermissionSet {
        use Permission::*;
        let own: &[Permission] = match self {
            Role::Viewer => return PermissionSet::from_iter([TaskRead]),
            Role::Submitter => return PermissionSet::from_iter([TaskRead, TaskCreate]),
            Role::Analyst => &[
                TaskControl,
                ArtifactDownload,
                RecipeWrite,
                LogRead,
                IndicatorLookup,
                HuntWrite,
                NetworkLive,
            ],
            Role::Operator => &[
                RecipeManage,
                TransformManage,
                IdentifyManage,
                MachineManage,
                SearchAdmin,
                HuntManage,
            ],
            Role::Admin => return PermissionSet::all(),
        };
        let base = match self {
            Role::Operator => Role::Analyst,
            _ => Role::Submitter,
        };
        base.permissions().union(own.iter().copied().collect())
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A string that names no built-in [`Role`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown role `{0}`")]
pub struct UnknownRoleError(pub String);

impl FromStr for Role {
    type Err = UnknownRoleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Role::ALL
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or_else(|| UnknownRoleError(s.to_owned()))
    }
}

/// The union of the permissions of the named roles.
///
/// Names that are not a built-in [`Role`] are skipped, which leaves room for
/// custom roles stored elsewhere.
pub fn permissions_of<'a>(roles: impl IntoIterator<Item = &'a str>) -> PermissionSet {
    roles
        .into_iter()
        .filter_map(|name| name.parse::<Role>().ok())
        .fold(PermissionSet::empty(), |acc, role| {
            acc.union(role.permissions())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(permissions: &[Permission]) -> PermissionSet {
        permissions.iter().copied().collect()
    }

    #[test]
    fn strings_round_trip() {
        for r in Role::ALL {
            assert_eq!(r.as_str().parse::<Role>(), Ok(r));
            assert_eq!(r.to_string(), r.as_str());
        }
        assert_eq!(
            "root".parse::<Role>(),
            Err(UnknownRoleError("root".to_owned()))
        );
        assert!("Admin".parse::<Role>().is_err());
    }

    #[test]
    fn role_permissions_match_the_table() {
        use Permission::*;
        assert_eq!(Role::Viewer.permissions(), set(&[TaskRead]));
        assert_eq!(Role::Submitter.permissions(), set(&[TaskRead, TaskCreate]));
        assert_eq!(
            Role::Analyst.permissions(),
            set(&[
                TaskRead,
                TaskCreate,
                TaskControl,
                ArtifactDownload,
                RecipeWrite,
                LogRead,
                IndicatorLookup,
                HuntWrite,
                NetworkLive
            ])
        );
        assert_eq!(
            Role::Operator.permissions(),
            set(&[
                TaskRead,
                TaskCreate,
                TaskControl,
                ArtifactDownload,
                RecipeWrite,
                LogRead,
                IndicatorLookup,
                HuntWrite,
                NetworkLive,
                RecipeManage,
                TransformManage,
                IdentifyManage,
                MachineManage,
                SearchAdmin,
                HuntManage
            ])
        );
    }

    #[test]
    fn admin_holds_everything_and_roles_nest() {
        assert_eq!(Role::Admin.permissions(), PermissionSet::all());
        for pair in Role::ALL.windows(2) {
            assert!(pair[0].permissions().is_subset(pair[1].permissions()));
            assert_ne!(pair[0].permissions(), pair[1].permissions());
        }
        for r in Role::ALL {
            assert!(r.permissions().is_subset(Role::Admin.permissions()));
        }
    }

    #[test]
    fn permissions_of_unions_and_skips_unknown() {
        assert_eq!(permissions_of([]), PermissionSet::empty());
        assert_eq!(permissions_of(["custom"]), PermissionSet::empty());
        assert_eq!(
            permissions_of(["viewer", "custom", "analyst"]),
            Role::Analyst.permissions()
        );
        let roles = ["admin".to_owned()];
        assert_eq!(
            permissions_of(roles.iter().map(String::as_str)),
            PermissionSet::all()
        );
    }
}
