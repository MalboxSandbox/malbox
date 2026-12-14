//! Resolves the credential of a request into a [`Principal`].

use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use cookie::Cookie;
use malbox_auth::{ApiKeyToken, SessionToken};
use malbox_database::repositories::{api_keys, sessions};
use time::OffsetDateTime;
use tracing::warn;

use super::AuthState;
use super::csrf::is_same_origin;
use super::principal::Principal;
use crate::http::error::Error;

/// Activity newer than this is not written again, sparing a write per request.
const TOUCH_INTERVAL: Duration = Duration::from_secs(60);

/// Middleware: attaches the request's [`Principal`] to its extensions.
///
/// A request without a valid credential continues unauthenticated; the route
/// guard decides whether that is acceptable. A request with a bad `Bearer`
/// token, or a cross-origin write on a session cookie, is refused here.
/// `Authorization` schemes other than `Bearer` (`Basic` from a proxy's own
/// authentication, say) are not ours and are ignored.
pub(crate) async fn authenticate(
    State(auth): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    match resolve(&auth, req.method(), req.headers()).await {
        Ok(Some(principal)) => {
            req.extensions_mut().insert(principal);
        }
        Ok(None) => {}
        Err(e) => return e.into_response(),
    }
    next.run(req).await
}

fn is_stale(seen: Option<OffsetDateTime>) -> bool {
    seen.is_none_or(|t| OffsetDateTime::now_utc() - t > TOUCH_INTERVAL)
}

/// What an `Authorization` header value presents.
enum Authorization {
    /// Another scheme, not meant for this server.
    Foreign,
    /// `Bearer` with a token that is not a well-formed API key.
    Malformed,
    Bearer(ApiKeyToken),
}

/// Classifies an `Authorization` header value; the scheme is case-insensitive.
fn authorization(value: &[u8]) -> Authorization {
    let Ok(value) = std::str::from_utf8(value) else {
        return Authorization::Foreign;
    };
    let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Authorization::Foreign;
    }
    ApiKeyToken::parse(token.trim()).map_or(Authorization::Malformed, Authorization::Bearer)
}

/// The session token in the cookie named `name`, if any header carries one.
pub(super) fn session_cookie(headers: &HeaderMap, name: &str) -> Option<SessionToken> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|cookie| cookie.name() == name)
        .and_then(|cookie| SessionToken::parse(cookie.value()))
}

async fn resolve(
    auth: &AuthState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Option<Principal>, Error> {
    let internal = |e: malbox_database::error::DatabaseError| Error::Internal(e.to_string());

    // A Bearer token is authoritative: it never falls back to the cookie.
    let bearer = headers
        .get(AUTHORIZATION)
        .map(|value| authorization(value.as_bytes()));
    if let Some(Authorization::Malformed) = bearer {
        return Err(Error::Unauthorized);
    }
    if let Some(Authorization::Bearer(token)) = bearer {
        let key = api_keys::resolve_api_key(&auth.pool, &token.digest())
            .await
            .map_err(internal)?
            .ok_or(Error::Unauthorized)?;
        if is_stale(key.last_used_on)
            && let Err(e) = api_keys::touch_api_key(&auth.pool, key.key_id).await
        {
            warn!(error = %e, "failed to record API key use");
        }
        return Ok(Some(Principal::from_api_key(key)));
    }

    let Some(token) = session_cookie(headers, auth.settings.cookie_name) else {
        return Ok(None);
    };
    let idle_secs = i64::try_from(auth.settings.session_idle.as_secs()).unwrap_or(i64::MAX);
    let Some(session) = sessions::resolve_session(&auth.pool, &token.digest(), idle_secs)
        .await
        .map_err(internal)?
    else {
        return Ok(None);
    };
    // Cookies are sent by the browser on its own, so a write must prove it
    // comes from a page of this origin.
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && !is_same_origin(headers) {
        return Err(Error::Forbidden);
    }
    if is_stale(Some(session.last_seen_on))
        && let Err(e) = sessions::touch_session(&auth.pool, session.session_id).await
    {
        warn!(error = %e, "failed to record session activity");
    }
    Ok(Some(Principal::from_session(session)))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn only_the_bearer_scheme_is_ours() {
        let token = ApiKeyToken::generate();
        let header = format!("Bearer {}", token.expose());
        let Authorization::Bearer(parsed) = authorization(header.as_bytes()) else {
            panic!("a well-formed Bearer token");
        };
        assert_eq!(parsed.expose(), token.expose());
        let lowercase = format!("bearer {}", token.expose());
        assert!(matches!(
            authorization(lowercase.as_bytes()),
            Authorization::Bearer(_)
        ));
        assert!(matches!(
            authorization(b"Bearer mbx_nope"),
            Authorization::Malformed
        ));
        assert!(matches!(authorization(b"Bearer"), Authorization::Malformed));
        let basic = format!("Basic {}", token.expose());
        assert!(matches!(
            authorization(basic.as_bytes()),
            Authorization::Foreign
        ));
        assert!(
            matches!(
                authorization(token.expose().as_bytes()),
                Authorization::Foreign
            ),
            "no scheme"
        );
    }

    #[test]
    fn session_cookie_is_found_among_others() {
        let token = SessionToken::generate();
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("theme=dark"));
        headers.append(
            COOKIE,
            HeaderValue::from_str(&format!("a=b; malbox_session={}; c=d", token.expose()))
                .expect("header"),
        );
        assert_eq!(
            session_cookie(&headers, "malbox_session").map(|t| t.expose().to_string()),
            Some(token.expose().to_string())
        );
        assert!(
            session_cookie(&headers, "__Host-malbox_session").is_none(),
            "the insecure cookie name is not accepted when the secure one is configured"
        );
        let mut malformed = HeaderMap::new();
        malformed.insert(
            COOKIE,
            HeaderValue::from_static("malbox_session=not-a-token"),
        );
        assert!(session_cookie(&malformed, "malbox_session").is_none());
    }
}
