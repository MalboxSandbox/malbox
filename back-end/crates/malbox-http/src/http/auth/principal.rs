//! The authenticated caller of a request.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use malbox_auth::{Permission, PermissionSet, permissions_of};
use malbox_database::Viewer;
use malbox_database::repositories::api_keys::ApiKeyPrincipal;
use malbox_database::repositories::sessions::SessionPrincipal;
use malbox_database::repositories::tasks::Task;
use uuid::Uuid;

use crate::http::error::Error;

/// How a principal authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Credential {
    /// Browser session with this id.
    Session(Uuid),
    /// API key with this id.
    ApiKey(Uuid),
}

/// Who a request acts as, and what it may do.
#[derive(Debug, Clone)]
pub(crate) struct Principal {
    pub user_id: Uuid,
    pub username: String,
    pub roles: Vec<String>,
    /// Effective permissions: those of the roles, narrowed by an API key's own list.
    pub permissions: PermissionSet,
    pub credential: Credential,
    /// The user must change the password before using anything but account routes.
    pub password_change_required: bool,
}

impl Principal {
    pub(crate) fn from_session(s: SessionPrincipal) -> Self {
        let permissions = permissions_of(s.roles.iter().map(String::as_str));
        Self {
            user_id: s.user_id,
            username: s.username,
            roles: s.roles,
            permissions,
            credential: Credential::Session(s.session_id),
            password_change_required: s.password_change_required,
        }
    }

    /// The key's permission list only ever narrows what the owner's roles
    /// grant now, so a key never outlives its owner's rights.
    pub(crate) fn from_api_key(k: ApiKeyPrincipal) -> Self {
        let granted = permissions_of(k.roles.iter().map(String::as_str));
        let permissions = match &k.permissions {
            None => granted,
            Some(list) => granted.intersection(
                list.iter()
                    .filter_map(|p| p.parse::<Permission>().ok())
                    .collect(),
            ),
        };
        Self {
            user_id: k.user_id,
            username: k.username,
            roles: k.roles,
            permissions,
            credential: Credential::ApiKey(k.key_id),
            password_change_required: false,
        }
    }

    pub(crate) fn has(&self, p: Permission) -> bool {
        self.permissions.contains(p)
    }

    /// Which tasks this principal sees.
    pub(crate) fn viewer(&self) -> Viewer {
        if self.has(Permission::TaskAll) {
            Viewer::All
        } else {
            Viewer::User(self.user_id)
        }
    }

    /// Whether this principal may change `task`, given that it can see it.
    pub(crate) fn can_write(&self, task: &Task) -> bool {
        self.has(Permission::TaskAll) || task.owner_id == Some(self.user_id)
    }

    pub(crate) fn session_id(&self) -> Option<Uuid> {
        match self.credential {
            Credential::Session(id) => Some(id),
            Credential::ApiKey(_) => None,
        }
    }

    /// `session` or `api_key`, as written to the audit log and `MeResponse`.
    pub(crate) fn credential_label(&self) -> &'static str {
        match self.credential {
            Credential::Session(_) => "session",
            Credential::ApiKey(_) => "api_key",
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(
            parts
                .extensions
                .get::<Principal>()
                .cloned()
                .ok_or(Error::Unauthorized),
        )
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A session principal holding the permissions of `roles`.
    pub(crate) fn session(user_id: Uuid, roles: &[&str]) -> Principal {
        Principal::from_session(SessionPrincipal {
            session_id: Uuid::new_v4(),
            user_id,
            username: "user".to_string(),
            roles: roles.iter().map(ToString::to_string).collect(),
            password_change_required: false,
            last_seen_on: time::OffsetDateTime::now_utc(),
        })
    }

    /// An API-key principal of a user with `roles`, restricted to `permissions`.
    pub(crate) fn api_key(roles: &[&str], permissions: Option<&[&str]>) -> Principal {
        Principal::from_api_key(ApiKeyPrincipal {
            key_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            username: "user".to_string(),
            roles: roles.iter().map(ToString::to_string).collect(),
            permissions: permissions.map(|p| p.iter().map(ToString::to_string).collect()),
            last_used_on: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use malbox_database::repositories::tasks::{TaskState, TaskVisibility};
    use time::{OffsetDateTime, PrimitiveDateTime};

    use super::testing::{api_key, session};
    use super::*;

    fn task(owner_id: Option<Uuid>) -> Task {
        let epoch = OffsetDateTime::UNIX_EPOCH;
        Task {
            id: 1,
            target: "sample.bin".to_string(),
            plugins: Vec::new(),
            excluded_plugins: Vec::new(),
            timeout: 300,
            priority: 1,
            machine_id: None,
            platform: None,
            snapshot_id: None,
            params: serde_json::json!({}),
            max_depth: 1,
            max_artifacts: 1,
            max_detonations: 1,
            max_total_bytes: 1,
            created_on: PrimitiveDateTime::new(epoch.date(), epoch.time()),
            started_on: None,
            completed_on: None,
            updated_at: None,
            deadline: epoch,
            status: TaskState::Pending,
            sample_id: None,
            parent_task_id: None,
            owner: None,
            tags: None,
            error_count: 0,
            artifact_count: 0,
            partial: false,
            shared_data: serde_json::json!({}),
            verdict_classification: None,
            verdict_score: None,
            verdict_artifact_id: None,
            owner_id,
            visibility: TaskVisibility::Instance,
        }
    }

    #[test]
    fn only_the_owner_or_a_task_all_holder_may_change_a_task() {
        let (owner, other) = (Uuid::new_v4(), Uuid::new_v4());
        let theirs = task(Some(owner));
        assert!(session(owner, &["submitter"]).can_write(&theirs));
        assert!(
            !session(other, &["operator"]).can_write(&theirs),
            "seeing an instance-visible task does not allow changing it"
        );
        assert!(session(other, &["admin"]).can_write(&theirs));

        let unowned = task(None);
        assert!(!session(other, &["operator"]).can_write(&unowned));
        assert!(session(other, &["admin"]).can_write(&unowned));
    }

    #[test]
    fn key_permissions_narrow_but_never_widen_the_owner_roles() {
        let unrestricted = api_key(&["analyst"], None);
        assert!(unrestricted.has(Permission::TaskCreate));
        assert!(!unrestricted.has(Permission::UserManage));

        let narrowed = api_key(&["analyst"], Some(&["task:read", "user:manage", "bogus"]));
        assert_eq!(
            narrowed.permissions.iter().collect::<Vec<_>>(),
            [Permission::TaskRead],
            "a permission the owner lacks, or an unknown one, grants nothing"
        );

        let demoted = api_key(&["viewer"], Some(&["task:read", "task:create"]));
        assert!(demoted.has(Permission::TaskRead));
        assert!(!demoted.has(Permission::TaskCreate));
        assert!(!narrowed.password_change_required);
    }

    #[test]
    fn unknown_roles_grant_nothing() {
        assert_eq!(
            session(Uuid::new_v4(), &["wizard"]).permissions,
            PermissionSet::empty()
        );
    }

    #[test]
    fn viewer_follows_task_all() {
        let id = Uuid::new_v4();
        assert_eq!(session(id, &["operator"]).viewer(), Viewer::User(id));
        assert_eq!(session(id, &["admin"]).viewer(), Viewer::All);
        let scoped = api_key(&["admin"], Some(&["task:read"]));
        assert_eq!(
            scoped.viewer(),
            Viewer::User(scoped.user_id),
            "a key without task:all sees only what its owner's own tasks allow"
        );
    }
}
