//! The Secrets page. Forms arrive as JSON, since form encoding would normalise line breaks in
//! values and files. Values never go into the page: panel code asks the reveal API for them.

use std::collections::{BTreeMap, BTreeSet};

use askama::Template;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kletka_types::secrets::{
    CreateSecretRequest, SecretFileInput, SecretFileOwner, SecretInfo, Sensitive,
    UpdateSecretRequest, normalize_secret_command, normalize_secret_mode, normalize_secret_path,
    validate_secret_description, validate_secret_env_key, validate_secret_env_value,
    validate_secret_name, validate_secret_package,
};
use serde::Deserialize;

use crate::audit::RequestMeta;
use crate::error::{ApiError, ApiResult};
use crate::routes::secrets as api;
use crate::routes::web::{Nav, login, nav_for, render, web_user};
use crate::routes::web_view::{FIELD_HEADER, TimeView, count, done, failed};
use crate::secrets;
use crate::state::AppState;

const SHOWN_VMS: usize = 3;

struct SecretView {
    id: String,
    name: String,
    description: String,
    contents: String,
    vms: Vec<VmLink>,
    more_vms: usize,
    updated: TimeView,
    delete_note: String,
}

struct VmLink {
    id: String,
    name: String,
}

fn joined(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [only] => only.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

impl From<SecretInfo> for SecretView {
    fn from(info: SecretInfo) -> Self {
        let contents: Vec<String> = [
            (info.env.len(), "variable"),
            (info.files.len(), "file"),
            (info.packages.len(), "package"),
            (info.commands.len(), "command"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, noun)| count(&n, noun))
        .collect();
        let names: Vec<String> = info.vms.iter().map(|vm| vm.name.clone()).collect();
        let delete_note = match names.as_slice() {
            [] => "It is not attached to any VM. This can't be undone.".to_string(),
            names => format!(
                "Detaches it from {}. A running VM keeps the values until it restarts. This \
                 can't be undone.",
                joined(names)
            ),
        };
        Self {
            id: info.id.to_string(),
            name: info.name,
            description: info.description,
            contents: match contents.is_empty() {
                true => "Empty".to_string(),
                false => contents.join(", "),
            },
            more_vms: info.vms.len().saturating_sub(SHOWN_VMS),
            vms: info
                .vms
                .into_iter()
                .take(SHOWN_VMS)
                .map(|vm| VmLink {
                    id: vm.id.to_string(),
                    name: vm.name,
                })
                .collect(),
            updated: TimeView::new(info.updated_at),
            delete_note,
        }
    }
}

#[derive(Template)]
#[template(path = "secrets.html")]
struct SecretsPage {
    nav: Nav,
    rows: Vec<SecretView>,
}

#[derive(Template)]
#[template(path = "secrets_live.html")]
struct SecretsLive {
    rows: Vec<SecretView>,
}

async fn rows(state: &AppState, user_id: &uuid::Uuid) -> ApiResult<Vec<SecretView>> {
    let list = secrets::list(&state.db, user_id).await?;
    Ok(list.into_iter().map(SecretView::from).collect())
}

pub async fn page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    match rows(&state, &user.user_id).await {
        Ok(rows) => render(SecretsPage {
            nav: nav_for(&state, &user, "secrets").await,
            rows,
        }),
        Err(err) => failed(&headers, err),
    }
}

pub async fn table(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match rows(&state, &user.user_id).await {
        Ok(rows) => render(SecretsLive { rows }),
        Err(err) => failed(&headers, err),
    }
}

#[derive(Debug, Deserialize)]
pub struct EnvRow {
    pub key: String,
    pub value: Sensitive,
    /// Set for a variable the secret already has, so that a new row can't silently overwrite one.
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Deserialize)]
pub struct FileRow {
    pub path: String,
    pub content_base64: Option<Sensitive>,
    pub mode: Option<String>,
    pub owner: Option<SecretFileOwner>,
    #[serde(default)]
    pub replace: bool,
}

/// What the editor sends: only what changed, in the order of its rows.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretForm {
    pub name: Option<String>,
    pub description: Option<String>,
    pub env: Vec<EnvRow>,
    pub remove_env: Vec<String>,
    pub files: Vec<FileRow>,
    pub remove_files: Vec<String>,
    pub packages: Option<Vec<String>>,
    pub commands: Option<Vec<String>>,
}

/// An error and the input it belongs to, such as `env-3-key`.
#[derive(Debug)]
struct RowError {
    field: Option<String>,
    error: ApiError,
}

impl From<ApiError> for RowError {
    fn from(error: ApiError) -> Self {
        let taken = error.message.starts_with("you already have a secret named");
        Self {
            field: taken.then(|| "name".to_string()),
            error,
        }
    }
}

fn at(field: impl Into<String>) -> impl FnOnce(String) -> RowError {
    move |message| RowError {
        field: Some(field.into()),
        error: ApiError::bad_request(message),
    }
}

fn refuse(headers: &HeaderMap, err: RowError) -> Response {
    let mut response = failed(headers, err.error);
    if let Some(value) = err.field.and_then(|f| HeaderValue::from_str(&f).ok()) {
        response.headers_mut().insert(FIELD_HEADER, value);
    }
    response
}

impl SecretForm {
    /// `existing` is the secret being edited; the checks here only add which row is at fault.
    fn into_update(self, existing: Option<&SecretInfo>) -> Result<UpdateSecretRequest, RowError> {
        let name = self.name.map(|name| name.trim().to_string());
        if let Some(name) = &name {
            validate_secret_name(name).map_err(at("name"))?;
        }
        let description = self.description.map(|text| text.trim().to_string());
        if let Some(description) = &description {
            validate_secret_description(description).map_err(at("description"))?;
        }

        let mut taken: BTreeSet<String> = existing
            .iter()
            .flat_map(|info| info.env.iter().cloned())
            .filter(|key| !self.remove_env.contains(key))
            .collect();
        let mut env: BTreeMap<String, Option<Sensitive>> =
            self.remove_env.into_iter().map(|key| (key, None)).collect();
        for (index, row) in self.env.into_iter().enumerate() {
            let key = row.key.trim().to_string();
            let field = format!("env-{index}-key");
            if key.is_empty() {
                return Err(at(field)("Enter a name for this variable.".into()));
            }
            validate_secret_env_key(&key).map_err(at(field.clone()))?;
            if !row.replace && !taken.insert(key.clone()) {
                return Err(at(field)(format!("'{key}' is already in this secret.")));
            }
            validate_secret_env_value(&key, row.value.expose())
                .map_err(at(format!("env-{index}-value")))?;
            env.insert(key, Some(row.value));
        }

        let mut taken: BTreeSet<String> = existing
            .iter()
            .flat_map(|info| info.files.iter().map(|file| file.path.clone()))
            .filter(|path| !self.remove_files.contains(path))
            .collect();
        let mut files = Vec::with_capacity(self.files.len());
        for (index, row) in self.files.into_iter().enumerate() {
            let field = format!("files-{index}-path");
            if row.path.trim().is_empty() {
                return Err(at(field)("Enter where this file goes in the VM.".into()));
            }
            let path = normalize_secret_path(row.path.trim()).map_err(at(field.clone()))?;
            if !row.replace && !taken.insert(path.clone()) {
                return Err(at(field)(format!("'{path}' is already in this secret.")));
            }
            if let Some(mode) = &row.mode {
                normalize_secret_mode(mode).map_err(at(format!("files-{index}-mode")))?;
            }
            files.push(SecretFileInput {
                path,
                content_base64: row.content_base64,
                mode: row.mode,
                owner: row.owner,
            });
        }

        for (index, package) in self.packages.iter().flatten().enumerate() {
            validate_secret_package(package).map_err(at(format!("packages-{index}")))?;
        }
        for (index, command) in self.commands.iter().flatten().enumerate() {
            normalize_secret_command(command).map_err(at(format!("commands-{index}")))?;
        }
        Ok(UpdateSecretRequest {
            name,
            description,
            env,
            files,
            remove_files: self.remove_files,
            packages: self.packages,
            commands: self.commands,
        })
    }
}

pub async fn create(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Json(form): Json<SecretForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let result = async {
        let mut req = form.into_update(None)?;
        let req = CreateSecretRequest {
            name: req.name.take().unwrap_or_default(),
            description: req.description.take().unwrap_or_default(),
            env: req
                .env
                .into_iter()
                .filter_map(|(key, value)| Some((key, value?)))
                .collect(),
            files: req.files,
            packages: req.packages.unwrap_or_default(),
            commands: req.commands.unwrap_or_default(),
        };
        let (_, Json(info)) = api::create(State(state), user.identity(), meta, Json(req)).await?;
        Ok(info)
    };
    match result.await {
        Ok(info) => done(
            &headers,
            &format!("Secret {} created", info.name),
            "/secrets",
        ),
        Err(err) => refuse(&headers, err),
    }
}

pub async fn update(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(form): Json<SecretForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let result = async {
        let row = secrets::find(&state.db, &user.user_id, &id).await?;
        let info = secrets::info(&state.db, &row).await?;
        let req = form.into_update(Some(&info))?;
        let applies = req.changes_contents();
        let id = Path(row.id);
        let Json(info) = api::update(State(state), user.identity(), meta, id, Json(req)).await?;
        Ok((info, applies))
    };
    match result.await {
        Ok((info, applies)) => {
            let mut message = format!("Secret {} saved", info.name);
            if applies && !info.vms.is_empty() {
                message.push_str(". Running VMs get the change when they restart.");
            }
            done(&headers, &message, "/secrets")
        }
        Err(err) => refuse(&headers, err),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let result = async {
        let row = secrets::find(&state.db, &user.user_id, &id).await?;
        let path = Path(row.id);
        let _ = api::delete(State(state), user.identity(), meta, path).await?;
        Ok::<_, ApiError>(row.name)
    };
    match result.await {
        Ok(name) => done(&headers, &format!("Secret {name} deleted"), "/secrets"),
        Err(err) => failed(&headers, err),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use kletka_types::secrets::encode_secret_content;
    use serde_json::{Value, json};

    use super::*;
    use crate::fake_cluster::FakeCluster;
    use crate::testing::{
        Page, TempDirGuard, call, json_req, panel_ajax, panel_json, panel_register, panel_send,
        test_state,
    };

    struct Panel {
        app: Router,
        state: AppState,
        _guard: TempDirGuard,
    }

    async fn panel() -> Panel {
        let (mut state, guard) = test_state().await;
        state.provisioner = Arc::new(FakeCluster::default().provisioner());
        Panel {
            app: crate::router(state.clone()),
            state,
            _guard: guard,
        }
    }

    impl Panel {
        async fn api(&self, cookie: &str, method: &str, uri: &str, body: Value) -> Value {
            let token = cookie.trim_start_matches("kletka_token=");
            let req = json_req(method, uri, Some(token), body);
            let (status, body) = call(self.app.clone(), req).await;
            assert!(status.is_success(), "{method} {uri}: {status} {body}");
            body
        }

        async fn get(&self, cookie: &str, uri: &str) -> Page {
            panel_send(&self.app, "GET", uri, cookie, "").await
        }

        async fn save(&self, cookie: &str, uri: &str, body: Value) -> Page {
            panel_json(&self.app, uri, cookie, body).await
        }

        async fn id_of(&self, cookie: &str, name: &str) -> String {
            let uri = format!("/v1/secrets/{name}");
            let info = self.api(cookie, "GET", &uri, json!({})).await;
            info["id"].as_str().unwrap().to_string()
        }

        async fn create(&self, cookie: &str, name: &str) -> String {
            let page = self.save(cookie, "/secrets", sample(name)).await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.text);
            self.id_of(cookie, name).await
        }

        async fn reveal(&self, cookie: &str, id: &str) -> Value {
            let uri = format!("/v1/secrets/{id}/reveal");
            self.api(cookie, "POST", &uri, json!({})).await
        }

        async fn attached(&self, cookie: &str, vm: &str) -> Vec<String> {
            let uri = format!("/v1/vms/{vm}/secrets");
            let info = self.api(cookie, "GET", &uri, json!({})).await;
            let secrets = info["secrets"].as_array().unwrap().iter();
            secrets
                .map(|secret| secret["id"].as_str().unwrap().to_string())
                .collect()
        }

        /// Creates a VM with the form and returns its id.
        async fn vm(&self, cookie: &str, name: &str, secrets: &str) -> String {
            let form = format!("name={name}&secrets={secrets}");
            let page = panel_ajax(&self.app, "/vms", cookie, &form).await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.text);
            let (id,): (String,) = crate::db::query_as("SELECT id FROM vms WHERE name = ?")
                .bind(name.to_string())
                .fetch_one(&self.state.db)
                .await
                .unwrap();
            id
        }
    }

    fn b64(content: &[u8]) -> Value {
        json!(encode_secret_content(content))
    }

    fn sample(name: &str) -> Value {
        json!({
            "name": name,
            "description": "<b>for tests</b>",
            "env": [{ "key": "TOKEN", "value": "hunter2" }, { "key": "URL", "value": "plain-url" }],
            "files": [
                { "path": "~/.npmrc", "content_base64": b64(b"file-body\r\n\r\n") },
                { "path": "/etc/key.bin", "content_base64": b64(&[0, 159, 255, 10]) },
            ],
            "packages": ["jq", "htop"],
        })
    }

    #[tokio::test]
    async fn pages_never_hold_values() {
        let p = panel().await;
        let cookie = panel_register(&p.app, "a@example.com").await;
        assert!(p.get(&cookie, "/secrets").await.text.contains("No secrets"));
        let id = p.create(&cookie, "prod").await;
        let vm = p.vm(&cookie, "web", &id).await;
        let files = b64(b"file-body\r\n\r\n");
        for uri in [
            "/secrets".to_string(),
            "/secrets/table".to_string(),
            "/vms".to_string(),
            format!("/vms/{vm}/secrets"),
            format!("/vms/{vm}/activity"),
        ] {
            let page = p.get(&cookie, &uri).await;
            assert_eq!(page.status, StatusCode::OK, "{uri}");
            assert!(!page.text.contains("<b>for tests"), "{uri}");
            for value in ["hunter2", "plain-url", "file-body", files.as_str().unwrap()] {
                assert!(!page.text.contains(value), "{uri} has {value}");
            }
        }
        let list = p.get(&cookie, "/secrets").await.text;
        assert!(list.contains("2 variables, 2 files, 2 packages"), "{list}");
        assert!(list.contains("Detaches it from web."), "{list}");

        let page = panel_ajax(&p.app, &format!("/secrets/{id}/delete"), &cookie, "").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert!(p.attached(&cookie, &vm).await.is_empty());
    }

    #[tokio::test]
    async fn edits_leave_untouched_values_alone() {
        let p = panel().await;
        let cookie = panel_register(&p.app, "a@example.com").await;
        let id = p.create(&cookie, "prod").await;
        let uri = format!("/secrets/{id}");
        let mut expected = p.reveal(&cookie, &id).await;
        let contents = |revealed: &Value, path: &str| {
            let files = revealed["files"].as_array().unwrap();
            let file = files.iter().find(|file| file["path"] == path).unwrap();
            file["content_base64"].clone()
        };
        let npmrc = contents(&expected, "/home/user/.npmrc");
        assert_eq!(npmrc, b64(b"file-body\r\n\r\n"));
        assert_eq!(contents(&expected, "/etc/key.bin"), b64(&[0, 159, 255, 10]));

        let page = p.save(&cookie, &uri, json!({ "description": "new" })).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert_eq!(p.reveal(&cookie, &id).await, expected);

        let change = json!({
            "env": [{ "key": "TOKEN", "value": "", "replace": true }],
            "files": [{ "path": "/etc/key.bin", "mode": "0640", "replace": true }],
        });
        let page = p.save(&cookie, &uri, change).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        expected["env"]["TOKEN"] = json!("");
        for file in expected["files"].as_array_mut().unwrap() {
            if file["path"] == "/etc/key.bin" {
                file["mode"] = json!("0640");
            }
        }
        assert_eq!(p.reveal(&cookie, &id).await, expected);

        let change = json!({ "remove_env": ["TOKEN"], "remove_files": ["/etc/key.bin"] });
        let page = p.save(&cookie, &uri, change).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        let left = p.reveal(&cookie, &id).await;
        assert_eq!(left["env"], json!({ "URL": "plain-url" }));
        assert_eq!(left["files"].as_array().unwrap().len(), 1);
        assert_eq!(left["packages"], expected["packages"]);
    }

    #[tokio::test]
    async fn errors_name_the_row() {
        let p = panel().await;
        let cookie = panel_register(&p.app, "a@example.com").await;
        let id = p.create(&cookie, "prod").await;
        let before = p.reveal(&cookie, &id).await;
        let ok = json!({ "key": "OK", "value": "sensitive-1" });
        let file = |path: &str| json!({ "path": path, "content_base64": "" });
        for (body, field) in [
            (json!({ "name": "Bad Name" }), "name"),
            (json!({ "description": "x".repeat(201) }), "description"),
            (
                json!({ "env": [ok, { "key": "1X", "value": "" }] }),
                "env-1-key",
            ),
            (
                json!({ "env": [ok, { "key": "", "value": "v" }] }),
                "env-1-key",
            ),
            (json!({ "env": [ok, ok] }), "env-1-key"),
            (
                json!({ "env": [ok, { "key": "B", "value": "sensitive-2\nx" }] }),
                "env-1-value",
            ),
            (
                json!({ "files": [file("/a"), file("/etc/passwd")] }),
                "files-1-path",
            ),
            (
                json!({ "files": [file("~/a"), file("/home/user/a")] }),
                "files-1-path",
            ),
            (
                json!({ "files": [{ "path": "/a", "content_base64": "", "mode": "9" }] }),
                "files-0-mode",
            ),
            (json!({ "packages": ["jq", "--bad"] }), "packages-1"),
            (json!({ "commands": ["true", "a\u{1b}"] }), "commands-1"),
        ] {
            let mut new = body.clone();
            if new.get("name").is_none() {
                new["name"] = json!("other");
            }
            for (uri, body) in [
                ("/secrets".to_string(), new),
                (format!("/secrets/{id}"), body),
            ] {
                let page = p.save(&cookie, &uri, body.clone()).await;
                assert_eq!(
                    page.status,
                    StatusCode::BAD_REQUEST,
                    "{body}: {}",
                    page.text
                );
                assert_eq!(page.header("x-field"), Some(field), "{body}: {}", page.text);
                assert!(!page.text.contains("sensitive"), "{}", page.text);
            }
        }
        // A new row must not overwrite what is already there.
        let clash = json!({ "env": [{ "key": "TOKEN", "value": "x" }] });
        let page = p.save(&cookie, &format!("/secrets/{id}"), clash).await;
        assert_eq!(page.header("x-field"), Some("env-0-key"), "{}", page.text);
        let page = p.save(&cookie, "/secrets", sample("prod")).await;
        assert_eq!(page.status, StatusCode::CONFLICT, "{}", page.text);
        assert_eq!(page.header("x-field"), Some("name"));

        assert_eq!(p.reveal(&cookie, &id).await, before);
        let list = p.api(&cookie, "GET", "/v1/secrets", json!({})).await;
        assert_eq!(list.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn secrets_belong_to_one_account() {
        let p = panel().await;
        let owner = panel_register(&p.app, "owner@example.com").await;
        let other = panel_register(&p.app, "other@example.com").await;
        let id = p.create(&owner, "prod").await;
        let before = p.reveal(&owner, &id).await;

        assert!(!p.get(&other, "/secrets").await.text.contains(&id));
        assert!(!p.get(&other, "/vms").await.text.contains(&id));
        for uri in [format!("/secrets/{id}"), "/secrets/prod".to_string()] {
            let page = p.save(&other, &uri, json!({ "description": "x" })).await;
            assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.text);
            let page = panel_ajax(&p.app, &format!("{uri}/delete"), &other, "").await;
            assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.text);
        }
        let form = format!("name=theirs&secrets={id}");
        let page = panel_ajax(&p.app, "/vms", &other, &form).await;
        assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.text);
        assert!(!page.text.contains(&id), "{}", page.text);

        let page = p.save("", "/secrets", sample("anonymous")).await;
        assert_eq!(page.header("hx-redirect"), Some("/login"));
        let page = p.get("", "/secrets").await;
        assert_eq!(page.location.as_deref(), Some("/login"));
        // Another site can't send JSON without a preflight, so forms must not get through.
        let page = panel_ajax(&p.app, "/secrets", &owner, "name=forged").await;
        assert_eq!(page.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(p.reveal(&owner, &id).await, before);
    }

    #[tokio::test]
    async fn vms_keep_the_picked_order_and_secrets_of_others() {
        let p = panel().await;
        let owner = panel_register(&p.app, "owner@example.com").await;
        let member = panel_register(&p.app, "member@example.com").await;
        let a = p.create(&owner, "a").await;
        let same_name = p.create(&owner, "npm").await;
        let theirs = p.create(&member, "npm").await;

        let vm = p.vm(&owner, "alone", &format!("{same_name},{a}")).await;
        assert_eq!(p.attached(&owner, &vm).await, [&*same_name, &*a]);
        let page = p.get(&owner, &format!("/vms/{vm}/secrets")).await;
        assert!(!page.text.contains("Anyone with access"));
        let uri = format!("/vms/{vm}/secrets");
        let form = format!("secrets={a},{same_name}");
        let page = panel_ajax(&p.app, &uri, &owner, &form).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert_eq!(p.attached(&owner, &vm).await, [&*a, &*same_name]);
        let page = panel_ajax(&p.app, &uri, &member, "secrets=").await;
        assert_ne!(page.status, StatusCode::OK);
        assert_eq!(p.attached(&owner, &vm).await.len(), 2);

        let page = panel_send(&p.app, "POST", "/namespaces", &owner, "name=team").await;
        let detail = page.location.unwrap();
        let add = "email=member%40example.com&role=member";
        panel_send(&p.app, "POST", &format!("{detail}/members"), &owner, add).await;
        let team = detail.trim_start_matches("/namespaces/");
        let vm = p
            .vm(&format!("{owner}; kletka_ns={team}"), "shared", &same_name)
            .await;
        let uri = format!("/vms/{vm}/secrets");
        let form = format!("secrets={same_name},{theirs}");
        let page = panel_ajax(&p.app, &uri, &member, &form).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);

        let page = p.get(&owner, &uri).await.text;
        assert!(page.contains("another user's"), "{page}");
        assert!(page.contains("Anyone with access"), "{page}");
        // Dropped without a confirmation, or with one for something else.
        for form in [
            "secrets=".to_string(),
            format!("secrets=&detach_others={a}"),
        ] {
            let page = panel_ajax(&p.app, &uri, &owner, &form).await;
            assert_eq!(page.status, StatusCode::CONFLICT, "{}", page.text);
        }
        assert_eq!(p.attached(&owner, &vm).await, [&*same_name, &*theirs]);
        let form = format!("secrets={theirs},{a}");
        let page = panel_ajax(&p.app, &uri, &owner, &form).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert_eq!(p.attached(&owner, &vm).await, [&*theirs, &*a]);
        let form = format!("secrets={a}&detach_others={theirs}");
        let page = panel_ajax(&p.app, &uri, &owner, &form).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert_eq!(p.attached(&owner, &vm).await, [&*a]);
        let page = p.get(&owner, &format!("/vms/{vm}/activity")).await.text;
        assert!(page.contains("Attached secrets changed"), "{page}");
        assert!(page.contains("attached a; detached npm"), "{page}");
    }

    #[tokio::test]
    async fn restart_needs_a_running_vm() {
        let p = panel().await;
        let cookie = panel_register(&p.app, "a@example.com").await;
        let stranger = panel_register(&p.app, "b@example.com").await;
        let vm = p.vm(&cookie, "web", "").await;
        crate::db::query("UPDATE vms SET status = 'stopped' WHERE id = ?")
            .bind(vm.clone())
            .execute(&p.state.db)
            .await
            .unwrap();
        let uri = format!("/vms/{vm}/restart");
        let page = panel_ajax(&p.app, &uri, &cookie, "").await;
        assert_eq!(page.status, StatusCode::CONFLICT, "{}", page.text);
        let page = panel_ajax(&p.app, &uri, &stranger, "").await;
        assert_ne!(page.status, StatusCode::OK);
        let (status,): (String,) = crate::db::query_as("SELECT status FROM vms WHERE id = ?")
            .bind(vm)
            .fetch_one(&p.state.db)
            .await
            .unwrap();
        assert_eq!(status, "stopped");
    }
}
