use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::auth::{
    Identity, NAMESPACE_COOKIE, UserContext, clear_token_cookie, cookie_value, lookup_token,
    session_cookie, set_token_cookie, token_from_headers,
};
use crate::credentials::{self, AuthError};
use crate::routes::web_view::sentence;
use crate::state::AppState;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    error: Option<String>,
    email: String,
    password: bool,
    providers: Vec<ProviderButton>,
}

#[derive(Template)]
#[template(path = "register.html")]
struct RegisterPage {
    error: Option<String>,
    email: String,
    password: bool,
    providers: Vec<ProviderButton>,
    require_approval: bool,
}

/// What a failed form shows to a browser that did not submit it through panel.js.
#[derive(Template)]
#[template(path = "error.html")]
pub(crate) struct ErrorPage {
    pub message: String,
}

pub(crate) struct ProviderButton {
    pub id: &'static str,
    pub label: &'static str,
}

pub(crate) fn provider_buttons(state: &AppState) -> Vec<ProviderButton> {
    state
        .auth
        .oauth
        .enabled()
        .iter()
        .map(|provider| ProviderButton {
            id: provider.as_str(),
            label: provider.label(),
        })
        .collect()
}

pub(crate) async fn list_images(state: &AppState) -> Vec<kletka_types::ImageInfo> {
    let mut images = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    if let Some(entries) = state.provisioner.runtime_guest_images().await {
        for (name, reference) in entries {
            seen.insert(name.clone());
            images.push(kletka_types::ImageInfo {
                name,
                reference,
                source: "builder".to_string(),
            });
        }
    }
    for (name, reference) in &state.provisioner.config.guest_images {
        if seen.insert(name.clone()) {
            images.push(kletka_types::ImageInfo {
                name: name.clone(),
                reference: reference.clone(),
                source: "pin".to_string(),
            });
        }
    }
    images
}

pub(crate) struct NsOption {
    pub id: String,
    pub name: String,
    pub role: String,
    pub current: bool,
}

pub(crate) struct Nav {
    pub active: &'static str,
    pub email: String,
    pub namespace: String,
    pub options: Vec<NsOption>,
    pub platform_admin: bool,
}

/// `active` is the sidebar entry to highlight.
pub(crate) async fn nav_for(state: &AppState, user: &UserContext, active: &'static str) -> Nav {
    let current = user.ns.id.to_string();
    let mut options: Vec<NsOption> = crate::namespaces::list_for_user(&state.db, &user.user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(row, role)| NsOption {
            current: row.id == current,
            id: row.id,
            name: row.name,
            role: role.to_string(),
        })
        .collect();
    if !options.iter().any(|option| option.current) {
        options.push(NsOption {
            id: current,
            name: user.ns.name.clone(),
            role: "platform admin".to_string(),
            current: true,
        });
    }
    Nav {
        active,
        email: user.email.clone(),
        namespace: user.ns.name.clone(),
        options,
        platform_admin: user.platform_admin,
    }
}

pub(crate) async fn web_identity(state: &AppState, headers: &HeaderMap) -> Option<Identity> {
    let token = token_from_headers(headers)?;
    lookup_token(state, &token).await
}

pub(crate) async fn web_user(state: &AppState, headers: &HeaderMap) -> Option<UserContext> {
    let identity = web_identity(state, headers).await?;
    let selector = cookie_value(headers, NAMESPACE_COOKIE);
    if selector.is_some()
        && let Ok(user) = identity
            .clone()
            .in_namespace(&state.db, selector.as_deref())
            .await
    {
        return Some(user);
    }
    identity.in_namespace(&state.db, None).await.ok()
}

pub(crate) fn namespace_cookie(state: &AppState, headers: &HeaderMap, id: &str) -> String {
    let year = 365 * 24 * 60 * 60;
    session_cookie(
        headers,
        &state.auth.oauth.public_url,
        NAMESPACE_COOKIE,
        id,
        year,
    )
}

pub(crate) fn is_hx(headers: &HeaderMap) -> bool {
    headers.contains_key("hx-request")
}

pub(crate) fn redirect_or_hx(headers: &HeaderMap, to: &str) -> Response {
    if is_hx(headers) {
        ([("HX-Redirect", to)], StatusCode::OK).into_response()
    } else {
        Redirect::to(to).into_response()
    }
}

pub(crate) fn login(headers: &HeaderMap) -> Response {
    redirect_or_hx(headers, "/login")
}

pub(crate) fn render<T: Template>(t: T) -> Response {
    match t.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("template error: {e}"),
        )
            .into_response(),
    }
}

pub async fn index() -> Response {
    Redirect::to("/vms").into_response()
}

fn login_error(state: &AppState, email: String, error: Option<String>) -> Response {
    render(LoginPage {
        error,
        email,
        password: state.auth.password,
        providers: provider_buttons(state),
    })
}

fn register_error(state: &AppState, email: String, error: Option<String>) -> Response {
    render(RegisterPage {
        error,
        email,
        password: state.auth.password,
        providers: provider_buttons(state),
        require_approval: state.auth.require_approval,
    })
}

pub async fn login_page(State(state): State<AppState>) -> Response {
    login_error(&state, String::new(), None)
}

pub async fn register_page(State(state): State<AppState>) -> Response {
    register_error(&state, String::new(), None)
}

#[derive(Debug, Deserialize)]
pub struct AuthForm {
    pub email: Option<String>,
    pub password: Option<String>,
}

fn auth_message(err: &AuthError) -> String {
    match err {
        AuthError::InvalidEmail => "Enter a full email address, like you@example.com.".into(),
        AuthError::WeakPassword => "Use a password of at least 8 characters.".into(),
        AuthError::EmailTaken => "This email is already registered. Log in instead.".into(),
        AuthError::UnknownEmail => "No account uses this email. Register first.".into(),
        AuthError::WrongPassword => "Wrong password.".into(),
        other => sentence(&other.to_string()),
    }
}

fn login_success(state: &AppState, headers: &HeaderMap, token: &str) -> Response {
    let mut response = redirect_or_hx(headers, "/vms");
    if let Ok(cookie) = set_token_cookie(headers, &state.auth.oauth.public_url, token).parse() {
        response
            .headers_mut()
            .insert(axum::http::header::SET_COOKIE, cookie);
    }
    response
}

pub async fn login_submit(
    State(state): State<AppState>,
    meta: crate::audit::RequestMeta,
    headers: HeaderMap,
    axum::Form(form): axum::Form<AuthForm>,
) -> Response {
    let email = form.email.unwrap_or_default();
    if !state.auth.password {
        let error = "Password sign-in is off. Use one of the buttons below.".to_string();
        return login_error(&state, email, Some(error));
    }
    let password = form.password.unwrap_or_default();
    match credentials::login(&state.db, &email, Some(&password), &meta, Some("web")).await {
        Ok(session) => login_success(&state, &headers, &session.token),
        Err(err) => login_error(&state, email, Some(auth_message(&err))),
    }
}

pub async fn register_submit(
    State(state): State<AppState>,
    meta: crate::audit::RequestMeta,
    headers: HeaderMap,
    axum::Form(form): axum::Form<AuthForm>,
) -> Response {
    let email = form.email.unwrap_or_default();
    if !state.auth.password {
        let error = "Password sign-up is off. Use one of the buttons below.".to_string();
        return register_error(&state, email, Some(error));
    }
    let password = form.password.unwrap_or_default();
    let needs_approval = crate::routes::auth::needs_approval(&state, &email);
    match credentials::signup(
        &state.db,
        &email,
        Some(&password),
        &meta,
        Some("web"),
        needs_approval,
    )
    .await
    {
        Ok(session) => login_success(&state, &headers, &session.token),
        Err(err) => register_error(&state, email, Some(auth_message(&err))),
    }
}

pub async fn logout() -> Response {
    (
        axum::response::AppendHeaders([
            (axum::http::header::SET_COOKIE, clear_token_cookie()),
            (
                axum::http::header::SET_COOKIE,
                format!("{NAMESPACE_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"),
            ),
        ]),
        Redirect::to("/login"),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use uuid::Uuid;

    async fn test_state() -> (AppState, crate::testing::TempDirGuard) {
        crate::testing::test_state().await
    }

    async fn test_state_with_guest_pin() -> (AppState, crate::testing::TempDirGuard) {
        let mut k8s = crate::k8s::K8sConfig::default();
        k8s.guest_images
            .insert("default".into(), "kletka-guest-default:dev".into());
        crate::testing::test_state_with_config(k8s).await
    }

    async fn body_text(res: Response) -> (StatusCode, HeaderMap, String) {
        let (mut parts, body) = res.into_parts();
        let status = parts.status;
        let headers = std::mem::take(&mut parts.headers);
        let bytes = body.collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&bytes).to_string())
    }

    fn cookie_of(headers: &HeaderMap) -> Option<String> {
        headers
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("kletka_token="))
            .map(|v| v.split(';').next().unwrap_or("").to_string())
    }

    #[tokio::test]
    async fn vm_page_lists_its_activity_escaped() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/register")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "email=a%40example.com&password=test-password-123",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (_, headers, _) = body_text(res.into_response()).await;
        let cookie = cookie_of(&headers).expect("set-cookie");
        let (owner,): (String,) = crate::db::query_as("SELECT id FROM users")
            .fetch_one(&state.db)
            .await
            .unwrap();
        let vm_id = Uuid::new_v4().to_string();
        crate::db::query(
            "INSERT INTO vms (id, namespace_id, name, status, created_at) \
             VALUES (?, ?, 'web', 'running', 1)",
        )
        .bind(&vm_id)
        .bind(&owner)
        .execute(&state.db)
        .await
        .unwrap();
        crate::audit::record(
            &state.db,
            crate::audit::Event::user(
                owner.parse().unwrap(),
                "session.exec",
                &crate::audit::RequestMeta {
                    ip: Some("198.51.100.4".into()),
                },
            )
            .vm(&vm_id, "web")
            .namespace(&owner)
            .detail(serde_json::json!({ "cmd": "echo <script>alert(1)</script>" })),
        )
        .await;

        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/vms/{vm_id}"))
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, _, text) = body_text(res.into_response()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("Recent activity"));
        assert!(text.contains("session.exec") && text.contains("Command run"));
        assert!(text.contains("198.51.100.4"));
        assert!(
            !text.contains("<script>alert(1)"),
            "user input must be escaped"
        );
    }

    #[tokio::test]
    async fn register_login_and_vm_flow() {
        let (state, _guard) = test_state_with_guest_pin().await;
        let app = crate::router(state.clone());

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, _, text) = body_text(res.into_response()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("kletka"));

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/register")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "email=u%40example.com&password=test-password-123",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, headers, _) = body_text(res.into_response()).await;
        assert!(status.is_redirection() || status.is_success(), "{status}");
        let cookie = cookie_of(&headers).expect("set-cookie");
        assert!(cookie.starts_with("kletka_token="));

        let res = app
            .clone()
            .oneshot(Request::builder().uri("/vms").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, _, _) = body_text(res.into_response()).await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        for uri in ["/vms", "/vms/table", "/v1/vms"] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header("cookie", &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let (status, _, _) = body_text(res.into_response()).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/vms")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("cookie", &cookie)
                    .body(Body::from("name=web1&image=default&vcpu=2&memory_mib=1024"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, _, text) = body_text(res.into_response()).await;
        assert!(status.is_server_error(), "{status}");
        assert!(
            text.contains("listed as failed"),
            "expected the panel to surface the create failure: {text}"
        );

        let failed: (String,) = crate::db::query_as("SELECT status FROM vms WHERE name = 'web1'")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(failed.0, "failed");
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/vms/web1")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, _, text) = body_text(res.into_response()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("web1"));

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/vms/web1/delete")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, _, _) = body_text(res.into_response()).await;
        assert!(status.is_redirection() || status.is_success(), "{status}");
        let gone: (i64,) = crate::db::query_as("SELECT COUNT(*) FROM vms WHERE name = 'web1'")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(gone.0, 0);
    }

    #[tokio::test]
    async fn vendored_assets_served_without_cdn() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state);
        for (path, contains) in [
            ("/assets/xterm.min.js", "Terminal"),
            ("/assets/xterm-addon-fit.min.js", "FitAddon"),
            ("/assets/htmx.min.js", "htmx"),
            ("/assets/tailwind.js", "tailwind"),
            ("/assets/xterm.min.css", "xterm"),
            ("/assets/panel.css", ".modal"),
            ("/assets/panel.js", "data-ajax"),
            ("/assets/vm.js", "file/push"),
            ("/assets/terminal.js", "Terminal"),
            ("/assets/secrets.js", "/reveal"),
            ("/assets/picker.js", "detach_others"),
        ] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains(contains), "{path} missing marker");
        }
        for path in ["/assets/..%2F..%2FCargo.toml", "/assets/nope.js"] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn login_wrong_password_shows_error() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state);
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/register")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "email=e%40example.com&password=test-password-123",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "email=e%40example.com&password=wrong-password-xyz",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, _, text) = body_text(res.into_response()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("Wrong password"));
        assert!(text.contains("e@example.com"), "the email is kept");
        assert!(!text.contains("wrong-password-xyz"));
    }
}
