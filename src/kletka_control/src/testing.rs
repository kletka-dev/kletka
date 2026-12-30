use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use crate::k8s::K8sConfig;
use crate::state::AppState;

pub(crate) const TEST_PASSWORD: &str = "test-password-123";

pub(crate) struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn test_pool(prefix: &str) -> (sqlx::AnyPool, TempDirGuard) {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite:{}/t.db?mode=rwc", dir.display());
    let pool = crate::db::connect(&url).await.unwrap();
    (pool, TempDirGuard(dir))
}

pub(crate) async fn test_state() -> (AppState, TempDirGuard) {
    let (pool, guard) = test_pool("kletka-ctl").await;
    (AppState::test(pool), guard)
}

pub(crate) async fn test_state_with_config(config: K8sConfig) -> (AppState, TempDirGuard) {
    let (pool, guard) = test_pool("kletka-ctl").await;
    (AppState::test_with_config(pool, config), guard)
}

pub(crate) async fn test_state_with_limits(
    limits: crate::ratelimit::RateLimits,
) -> (AppState, TempDirGuard) {
    let (pool, guard) = test_pool("kletka-ctl").await;
    (
        AppState::test_with_config_and_limits(pool, K8sConfig::default(), limits),
        guard,
    )
}

pub(crate) fn json_req(
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    builder
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap()
}

pub(crate) async fn call(app: Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

pub(crate) async fn signup(app: &Router, email: &str) -> (String, String) {
    let (status, body) = call(
        app.clone(),
        json_req(
            "POST",
            "/v1/auth/signup",
            None,
            serde_json::json!({"email": email, "password": TEST_PASSWORD}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (
        body["token"].as_str().unwrap().to_string(),
        body["user_id"].as_str().unwrap().to_string(),
    )
}

/// A response of the web panel.
pub(crate) struct Page {
    pub status: StatusCode,
    pub location: Option<String>,
    pub cookies: Vec<String>,
    pub text: String,
    headers: axum::http::HeaderMap,
}

impl Page {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

async fn panel_request(app: &axum::Router, req: axum::http::request::Builder, form: &str) -> Page {
    let res = app
        .clone()
        .oneshot(req.body(Body::from(form.to_string())).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let header = |name| {
        parts
            .headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or_default().to_string())
            .collect::<Vec<_>>()
    };
    let bytes = body.collect().await.unwrap().to_bytes();
    Page {
        status: parts.status,
        location: header(axum::http::header::LOCATION).into_iter().next(),
        cookies: header(axum::http::header::SET_COOKIE),
        text: String::from_utf8_lossy(&bytes).into_owned(),
        headers: parts.headers,
    }
}

fn panel_builder(method: &str, uri: &str, cookie: &str) -> axum::http::request::Builder {
    let mut builder = Request::builder().method(method).uri(uri);
    if !cookie.is_empty() {
        builder = builder.header("cookie", cookie);
    }
    if method == "POST" {
        builder = builder.header("content-type", "application/x-www-form-urlencoded");
    }
    builder
}

/// A page load or a form submitted without JavaScript.
pub(crate) async fn panel_send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: &str,
    form: &str,
) -> Page {
    panel_request(app, panel_builder(method, uri, cookie), form).await
}

/// A form submitted by panel.js.
pub(crate) async fn panel_ajax(app: &axum::Router, uri: &str, cookie: &str, form: &str) -> Page {
    let builder = panel_builder("POST", uri, cookie).header("hx-request", "true");
    panel_request(app, builder, form).await
}

/// What page code with its own request body sends.
pub(crate) async fn panel_json(
    app: &axum::Router,
    uri: &str,
    cookie: &str,
    body: serde_json::Value,
) -> Page {
    let builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("cookie", cookie)
        .header("content-type", "application/json")
        .header("hx-request", "true");
    panel_request(app, builder, &body.to_string()).await
}

/// Registers an account and returns its session cookie.
pub(crate) async fn panel_register(app: &axum::Router, email: &str) -> String {
    let email = email.replace('@', "%40");
    let form = format!("email={email}&password=test-password-123");
    let page = panel_send(app, "POST", "/register", "", &form).await;
    page.cookies
        .into_iter()
        .find(|c| c.starts_with("kletka_token="))
        .expect("session cookie")
}
