//! Route registration with a mandatory access level.
//!
//! [`Routes`] is the only way handlers reach the router, so no route exists
//! without a declared [`Access`], and the table of all of them can be checked.

use axum::Router;
use axum::extract::Request;
use axum::handler::Handler;
use axum::http::Method;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{self, MethodRouter};
use malbox_auth::Permission;

use super::principal::{Credential, Principal};
use crate::http::AppState;
use crate::http::error::Error;

/// Who may call a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Anyone, authenticated or not: the health check and login.
    Public,
    /// Any authenticated principal, even with a pending password change.
    Account,
    /// Any authenticated principal.
    Authenticated,
    /// A browser session only: managing one's own credentials, which an API
    /// key must not be able to mint or revoke.
    Session,
    /// A principal holding this permission.
    Permission(Permission),
}

/// One registered route and its access level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteAccess {
    pub method: Method,
    pub path: &'static str,
    pub access: Access,
}

/// A router under construction plus the access table of its routes.
pub(crate) struct Routes<S = AppState> {
    router: Router<S>,
    table: Vec<RouteAccess>,
}

impl<S: Clone + Send + Sync + 'static> Routes<S> {
    pub(crate) fn new() -> Self {
        Self {
            router: Router::new(),
            table: Vec::new(),
        }
    }

    /// Registers `handler`, which must serve exactly `method`, behind the
    /// guard for `access`. The general form, for method routers that carry
    /// their own layers (body limits).
    pub(crate) fn route(
        mut self,
        method: Method,
        path: &'static str,
        access: Access,
        handler: MethodRouter<S>,
    ) -> Self {
        let guarded = handler.route_layer(middleware::from_fn(move |req: Request, next: Next| {
            guard(access, req, next)
        }));
        self.router = self.router.route(path, guarded);
        self.table.push(RouteAccess {
            method,
            path,
            access,
        });
        self
    }

    pub(crate) fn get<H, T>(self, path: &'static str, access: Access, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route(Method::GET, path, access, routing::get(handler))
    }

    pub(crate) fn post<H, T>(self, path: &'static str, access: Access, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route(Method::POST, path, access, routing::post(handler))
    }

    pub(crate) fn put<H, T>(self, path: &'static str, access: Access, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route(Method::PUT, path, access, routing::put(handler))
    }

    pub(crate) fn patch<H, T>(self, path: &'static str, access: Access, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route(Method::PATCH, path, access, routing::patch(handler))
    }

    pub(crate) fn delete<H, T>(self, path: &'static str, access: Access, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.route(Method::DELETE, path, access, routing::delete(handler))
    }

    pub(crate) fn merge(mut self, other: Self) -> Self {
        self.router = self.router.merge(other.router);
        self.table.extend(other.table);
        self
    }

    /// Every registered route with its access level.
    pub(crate) fn table(&self) -> &[RouteAccess] {
        &self.table
    }

    pub(crate) fn into_router(self) -> Router<S> {
        self.router
    }
}

async fn guard(access: Access, req: Request, next: Next) -> Response {
    match check(access, req.extensions().get::<Principal>()) {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    }
}

/// Whether `principal` (`None` when the request carried no valid credential)
/// may call a route with `access`.
pub(crate) fn check(access: Access, principal: Option<&Principal>) -> Result<(), Error> {
    if access == Access::Public {
        return Ok(());
    }
    let principal = principal.ok_or(Error::Unauthorized)?;
    if principal.password_change_required && access != Access::Account {
        return Err(Error::Forbidden);
    }
    let allowed = match access {
        Access::Public | Access::Account | Access::Authenticated => true,
        Access::Session => matches!(principal.credential, Credential::Session(_)),
        Access::Permission(p) => principal.has(p),
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::super::principal::testing::{api_key, session};
    use super::*;

    const LEVELS: [Access; 6] = [
        Access::Public,
        Access::Account,
        Access::Authenticated,
        Access::Session,
        Access::Permission(Permission::TaskRead),
        Access::Permission(Permission::UserManage),
    ];

    /// Outcome per level of [`LEVELS`]: `None` allowed, else the status.
    fn outcomes(principal: Option<&Principal>) -> [Option<u16>; 6] {
        LEVELS.map(|access| {
            check(access, principal)
                .err()
                .map(|e| e.into_response().status().as_u16())
        })
    }

    #[test]
    fn anonymous_reaches_public_routes_only() {
        assert_eq!(
            outcomes(None),
            [None, Some(401), Some(401), Some(401), Some(401), Some(401)]
        );
    }

    #[test]
    fn session_is_bound_by_its_permissions() {
        let analyst = session(Uuid::new_v4(), &["analyst"]);
        assert_eq!(
            outcomes(Some(&analyst)),
            [None, None, None, None, None, Some(403)]
        );
        let admin = session(Uuid::new_v4(), &["admin"]);
        assert_eq!(outcomes(Some(&admin)), [None; 6]);
    }

    #[test]
    fn api_key_cannot_use_session_routes() {
        let key = api_key(&["admin"], None);
        assert_eq!(
            outcomes(Some(&key)),
            [None, None, None, Some(403), None, None]
        );
    }

    #[test]
    fn restricted_api_key_keeps_only_its_subset() {
        let key = api_key(&["admin"], Some(&["task:read"]));
        assert_eq!(
            outcomes(Some(&key)),
            [None, None, None, Some(403), None, Some(403)]
        );
    }

    #[test]
    fn pending_password_change_reaches_account_routes_only() {
        let mut pending = session(Uuid::new_v4(), &["admin"]);
        pending.password_change_required = true;
        assert_eq!(
            outcomes(Some(&pending)),
            [None, None, Some(403), Some(403), Some(403), Some(403)]
        );
    }
}
