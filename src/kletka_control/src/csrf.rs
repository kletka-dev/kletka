//! Keeps other sites from acting through the session cookie of a signed-in browser.

use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

fn authority(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split('/').next()?.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    Some(match authority.strip_suffix(default_port) {
        Some(host) => host.to_string(),
        None => authority,
    })
}

/// Whether `origin` is the address that the request itself was sent to.
fn is_own_origin(parts: &Parts, origin: &str, public_url: &str) -> bool {
    let Some(from) = authority(origin) else {
        return false;
    };
    if authority(public_url).is_some_and(|own| own == from) {
        return true;
    }
    let scheme = origin.split("://").next().unwrap_or_default();
    // Browsers do not let a page choose either header on a request to another site.
    let named = [header::HOST.as_str(), "x-forwarded-host"]
        .into_iter()
        .filter_map(|name| parts.headers.get(name)?.to_str().ok());
    parts
        .uri
        .authority()
        .map(|own| own.as_str())
        .into_iter()
        .chain(named)
        .any(|host| authority(&format!("{scheme}://{}", host.trim())).as_ref() == Some(&from))
}

/// Requests without any browser header come from the CLI and other clients, which have no cookies
/// that a site could borrow.
fn is_forged(parts: &Parts, public_url: &str) -> bool {
    let safe = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS)
        && !parts.headers.contains_key(header::UPGRADE);
    if safe || parts.headers.contains_key(header::AUTHORIZATION) {
        return false;
    }
    let text = |name: &str| {
        let value = parts.headers.get(name)?;
        Some(value.to_str().unwrap_or("null"))
    };
    match text("sec-fetch-site") {
        Some("same-origin" | "none") => false,
        Some(_) => true,
        None => text("origin").is_some_and(|origin| !is_own_origin(parts, origin, public_url)),
    }
}

pub async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let mut response = if is_forged(&parts, &state.auth.oauth.public_url) {
        (
            StatusCode::FORBIDDEN,
            "cross-site requests to the control plane are not allowed\n",
        )
            .into_response()
    } else {
        next.run(Request::from_parts(parts, body)).await
    };
    let headers = response.headers_mut();
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("SAMEORIGIN"));
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static("frame-ancestors 'self'"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TEST_PASSWORD, test_state};
    use axum::body::Body;
    use tower::ServiceExt;

    fn forged_at(public_url: &str, method: &str, headers: &[(&str, &str)]) -> bool {
        let mut builder = Request::builder().method(method).uri("/vms");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        is_forged(&builder.body(()).unwrap().into_parts().0, public_url)
    }

    #[test]
    fn forged_requests_are_recognized() {
        let host = ("host", "kletka.example.com");
        let forged = |method: &str, headers: &[(&str, &str)]| {
            forged_at("", method, &[&[host], headers].concat())
        };
        let sibling = ("origin", "https://blog.example.com");
        assert!(forged("POST", &[sibling]));
        assert!(forged("DELETE", &[sibling]));
        assert!(forged("POST", &[("origin", "null")]));
        assert!(forged(
            "POST",
            &[("origin", "https://kletka.example.com:8443")]
        ));
        assert!(forged(
            "POST",
            &[("origin", "https://kletka.example.com.evil.test")]
        ));
        assert!(forged("POST", &[("sec-fetch-site", "same-site")]));
        assert!(forged("POST", &[("sec-fetch-site", "cross-site")]));
        assert!(forged("GET", &[sibling, ("upgrade", "websocket")]));
        assert!(!forged("GET", &[sibling]));
        assert!(!forged("POST", &[]));
        assert!(!forged("POST", &[("origin", "https://kletka.example.com")]));
        assert!(!forged(
            "POST",
            &[("origin", "http://KLETKA.example.com:80")]
        ));
        assert!(!forged(
            "POST",
            &[("sec-fetch-site", "same-origin"), ("origin", "null")]
        ));
        assert!(!forged("POST", &[sibling, ("authorization", "Bearer x")]));
    }

    #[test]
    fn proxies_that_rewrite_the_host_still_work() {
        let origin = ("origin", "https://kletka.example.com");
        let inner = ("host", "10.0.0.7:8080");
        assert!(forged_at("", "POST", &[inner, origin]));
        let forwarded = ("x-forwarded-host", "kletka.example.com");
        assert!(!forged_at("", "POST", &[inner, origin, forwarded]));
        assert!(!forged_at(
            "https://kletka.example.com",
            "POST",
            &[inner, origin]
        ));
    }

    #[tokio::test]
    async fn the_panel_is_guarded_and_its_cookie_is_secure_over_https() {
        let (state, _guard) = test_state().await;
        assert!(state.publish.domain().is_none());
        let app = crate::router(state);
        let register = async |email: &str, headers: &[(&str, &str)]| {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/register")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("host", "kletka.example.com");
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let form = format!("email={email}%40example.com&password={TEST_PASSWORD}");
            let request = builder.body(Body::from(form)).unwrap();
            app.clone().oneshot(request).await.unwrap()
        };
        let cookie = |response: &Response| {
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .to_string()
        };

        let blocked = register("a", &[("origin", "https://blog.example.com")]).await;
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
        assert!(!blocked.headers().contains_key(header::SET_COOKIE));
        assert_eq!(blocked.headers()[header::X_FRAME_OPTIONS], "SAMEORIGIN");

        let https = register("a", &[("origin", "https://kletka.example.com")]).await;
        assert!(cookie(&https).ends_with("; Secure"), "{}", cookie(&https));
        let proxied = register("b", &[("x-forwarded-proto", "https")]).await;
        assert!(cookie(&proxied).ends_with("; Secure"));
        let http = register("c", &[("origin", "http://kletka.example.com")]).await;
        assert!(cookie(&http).starts_with("kletka_token=") && !cookie(&http).contains("Secure"));
    }
}
