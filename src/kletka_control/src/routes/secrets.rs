use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use kletka_types::secrets::{
    CreateSecretRequest, RevealedSecret, RevealedSecretFile, SecretContents, SecretInfo,
    SetVmSecretsRequest, UpdateSecretRequest, VmSecret, VmSecrets, validate_secret_description,
    validate_secret_name,
};
use uuid::Uuid;

use crate::audit::{self, Event, RequestMeta};
use crate::auth::{Identity, UserContext};
use crate::error::{ApiError, ApiResult};
use crate::routes::vms::{VmRow, find_vm};
use crate::secrets::{self, SecretRow};
use crate::state::AppState;

fn counts(name: &str, contents: &SecretContents) -> serde_json::Value {
    serde_json::json!({
        "secret": name,
        "env": contents.env.len(),
        "files": contents.files.len(),
        "packages": contents.packages.len(),
        "commands": contents.commands.len(),
    })
}

pub async fn list(
    State(state): State<AppState>,
    user: Identity,
) -> ApiResult<Json<Vec<SecretInfo>>> {
    Ok(Json(secrets::list(&state.db, &user.user_id).await?))
}

pub async fn show(
    State(state): State<AppState>,
    user: Identity,
    Path(key): Path<String>,
) -> ApiResult<Json<SecretInfo>> {
    let row = secrets::find(&state.db, &user.user_id, &key).await?;
    Ok(Json(secrets::info(&state.db, &row).await?))
}

pub async fn create(
    State(state): State<AppState>,
    user: Identity,
    meta: RequestMeta,
    Json(req): Json<CreateSecretRequest>,
) -> ApiResult<(StatusCode, Json<SecretInfo>)> {
    let name = req.name.trim();
    let description = req.description.trim();
    validate_secret_name(name).map_err(ApiError::bad_request)?;
    validate_secret_description(description).map_err(ApiError::bad_request)?;
    let contents = SecretContents::from_create(&req).map_err(ApiError::bad_request)?;
    let row = secrets::create(&state, &user.user_id, name, description, &contents).await?;
    audit::record(
        &state.db,
        Event::user(user.user_id, "secret.create", &meta).detail(counts(name, &contents)),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(secrets::info(&state.db, &row).await?),
    ))
}

pub async fn update(
    State(state): State<AppState>,
    user: Identity,
    meta: RequestMeta,
    Path(key): Path<String>,
    Json(req): Json<UpdateSecretRequest>,
) -> ApiResult<Json<SecretInfo>> {
    let row = secrets::find(&state.db, &user.user_id, &key).await?;
    let name = req.name.as_deref().unwrap_or(&row.name).trim();
    let description = req
        .description
        .as_deref()
        .unwrap_or(&row.description)
        .trim();
    validate_secret_name(name).map_err(ApiError::bad_request)?;
    validate_secret_description(description).map_err(ApiError::bad_request)?;

    let edited = if req.changes_contents() {
        let stored = secrets::read(&state, &row).await?;
        let mut contents = stored.contents.clone();
        contents.apply(&req).map_err(ApiError::bad_request)?;
        secrets::check_attached_vms(&state.db, &row, &contents).await?;
        Some((stored, contents))
    } else {
        None
    };
    if name != row.name || description != row.description {
        secrets::rename(&state.db, &row, name, description).await?;
    }
    let mut detail = serde_json::json!({ "secret": name });
    if name != row.name {
        detail["from"] = row.name.clone().into();
    }
    if let Some((stored, contents)) = edited {
        if contents != stored.contents {
            if let Err(err) = secrets::store(&state, &row, stored, &contents).await {
                secrets::rename(&state.db, &row, &row.name, &row.description).await?;
                return Err(err);
            }
            let vms = secrets::attached_vms(&state.db, &row.id).await?;
            let ids: Vec<Uuid> = vms.iter().map(|vm| vm.id).collect();
            secrets::sync_vms(&state, &ids).await;
        }
        detail = merge_json(detail, counts(name, &contents));
    }
    audit::record(
        &state.db,
        Event::user(user.user_id, "secret.update", &meta).detail(detail),
    )
    .await;
    let row = secrets::find(&state.db, &user.user_id, &row.id).await?;
    Ok(Json(secrets::info(&state.db, &row).await?))
}

fn merge_json(mut base: serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    if let (Some(base), serde_json::Value::Object(extra)) = (base.as_object_mut(), extra) {
        base.extend(extra);
    }
    base
}

pub async fn delete(
    State(state): State<AppState>,
    user: Identity,
    meta: RequestMeta,
    Path(key): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let row = secrets::find(&state.db, &user.user_id, &key).await?;
    let vms = secrets::delete(&state, &row).await?;
    audit::record(
        &state.db,
        Event::user(user.user_id, "secret.delete", &meta)
            .detail(serde_json::json!({ "secret": row.name, "vms": vms.len() })),
    )
    .await;
    Ok(Json(serde_json::json!({
        "deleted": row.name,
        "detached_from": vms,
    })))
}

pub async fn reveal(
    State(state): State<AppState>,
    user: Identity,
    meta: RequestMeta,
    Path(key): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let row = secrets::find(&state.db, &user.user_id, &key).await?;
    let contents = secrets::read(&state, &row).await?.contents;
    audit::record(
        &state.db,
        Event::user(user.user_id, "secret.reveal", &meta).detail(counts(&row.name, &contents)),
    )
    .await;
    let revealed = RevealedSecret {
        id: row.uuid()?,
        name: row.name,
        files: contents
            .files
            .into_iter()
            .map(|(path, file)| RevealedSecretFile {
                path,
                size: file.size(),
                mode: file.mode,
                owner: file.owner,
                content_base64: file.content_base64,
            })
            .collect(),
        env: contents.env,
        packages: contents.packages,
        commands: contents.commands,
    };
    Ok(([(CACHE_CONTROL, "no-store")], Json(revealed)))
}

async fn vm_secrets(
    state: &AppState,
    user: &UserContext,
    vm: &VmRow,
    rows: &[SecretRow],
) -> ApiResult<VmSecrets> {
    Ok(VmSecrets {
        secrets: rows
            .iter()
            .map(|row| {
                Ok(VmSecret {
                    id: row.uuid()?,
                    name: row.name.clone(),
                    owned: row.owned_by(&user.user_id),
                })
            })
            .collect::<ApiResult<_>>()?,
        restart_required: secrets::restart_required(vm, rows),
        guest_image_current: state
            .provisioner
            .guest_image_is_current(&vm.uuid()?, &vm.image)
            .await,
    })
}

pub async fn list_for_vm(
    State(state): State<AppState>,
    user: UserContext,
    Path(id): Path<String>,
) -> ApiResult<Json<VmSecrets>> {
    let vm = find_vm(&state.db, &user, &id).await?;
    let rows = secrets::attached(&state.db, &vm.id).await?;
    Ok(Json(vm_secrets(&state, &user, &vm, &rows).await?))
}

pub async fn set_for_vm(
    State(state): State<AppState>,
    user: UserContext,
    meta: RequestMeta,
    Path(id): Path<String>,
    Json(req): Json<SetVmSecretsRequest>,
) -> ApiResult<Json<VmSecrets>> {
    let vm = find_vm(&state.db, &user, &id).await?;
    if vm.status == "cloning" {
        return Err(ApiError::conflict(
            "a clone of this VM is in progress; wait for it to finish",
        ));
    }
    let replaced = secrets::replace_attachments(
        &state.db,
        &user.user_id,
        &vm,
        &req.secrets,
        req.detach_others,
    )
    .await?;
    secrets::sync_vms(&state, &[vm.uuid()?]).await;
    let names =
        |rows: &[SecretRow]| -> Vec<String> { rows.iter().map(|row| row.name.clone()).collect() };
    audit::record(
        &state.db,
        Event::user(user.user_id, "vm.secrets", &meta)
            .for_vm(&vm)
            .detail(serde_json::json!({
                "secrets": names(&replaced.rows),
                "attached": names(&replaced.attached),
                "detached": names(&replaced.detached),
            })),
    )
    .await;
    for row in &replaced.detached {
        if !row.owned_by(&user.user_id)
            && let Ok(owner) = row.user_id.parse()
        {
            audit::record(
                &state.db,
                Event::system(owner, "secret.detached")
                    .for_vm(&vm)
                    .detail(serde_json::json!({ "secret": row.name, "by": user.email })),
            )
            .await;
        }
    }
    Ok(Json(vm_secrets(&state, &user, &vm, &replaced.rows).await?))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::http::{Method, StatusCode};
    use kletka_types::secrets::{
        MAX_SECRET_BYTES, MAX_SECRETS_PER_USER, MAX_SECRETS_PER_VM, SecretContents,
        encode_secret_content,
    };
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use crate::fake_cluster::FakeCluster;
    use crate::state::AppState;
    use crate::testing::{TempDirGuard, call, json_req, signup, test_state};

    struct Harness {
        app: Router,
        state: AppState,
        cluster: FakeCluster,
        _guard: TempDirGuard,
    }

    async fn harness() -> Harness {
        let (mut state, guard) = test_state().await;
        let cluster = FakeCluster::default();
        state.provisioner = Arc::new(cluster.provisioner());
        Harness {
            app: crate::router(state.clone()),
            state,
            cluster,
            _guard: guard,
        }
    }

    impl Harness {
        async fn send(
            &self,
            token: &str,
            method: &str,
            uri: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            call(self.app.clone(), json_req(method, uri, Some(token), body)).await
        }

        async fn ok(&self, token: &str, method: &str, uri: &str, body: Value) -> Value {
            let (status, body) = self.send(token, method, uri, body).await;
            assert!(status.is_success(), "{method} {uri}: {status} {body}");
            body
        }

        async fn refused(&self, token: &str, method: &str, uri: &str, body: Value) -> String {
            let (status, body) = self.send(token, method, uri, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {uri}: {body}");
            body["error"].as_str().unwrap().to_string()
        }

        async fn create_vm(&self, token: &str, name: &str, secrets: Value) -> String {
            let body = json!({ "name": name, "secrets": secrets });
            let created = self.ok(token, "POST", "/v1/vms", body).await;
            created["vm"]["id"].as_str().unwrap().to_string()
        }

        fn vm_value(&self, vm: &str, key: &str) -> Option<String> {
            self.cluster.secret_value(&format!("vm-{vm}-token"), key)
        }

        fn bundle(&self, vm: &str) -> SecretContents {
            serde_json::from_str(&self.vm_value(vm, "secrets.json").unwrap()).unwrap()
        }

        async fn set_status(&self, vm: &str, status: &str) {
            crate::db::query("UPDATE vms SET status = ? WHERE id = ?")
                .bind(status.to_string())
                .bind(vm.to_string())
                .execute(&self.state.db)
                .await
                .unwrap();
        }

        async fn share_namespace(&self, owner: &str, member: &str) -> String {
            let ns = self
                .ok(owner, "POST", "/v1/namespaces", json!({ "name": "team" }))
                .await;
            self.ok(
                owner,
                "POST",
                "/v1/namespaces/team/members",
                json!({ "email": member }),
            )
            .await;
            ns["id"].as_str().unwrap().to_string()
        }

        async fn database_dump(&self) -> String {
            let mut dump = String::new();
            for sql in [
                "SELECT COALESCE(env_keys || files || packages || name || description, '') \
                 FROM account_secrets",
                "SELECT COALESCE(detail, '') FROM audit_events",
                "SELECT COALESCE(spec_json, '') FROM jobs",
                "SELECT COALESCE(applied_secrets, '') FROM vms",
            ] {
                let rows: Vec<(String,)> = crate::db::query_as(sql)
                    .fetch_all(&self.state.db)
                    .await
                    .unwrap();
                for (row,) in rows {
                    dump.push_str(&row);
                    dump.push('\n');
                }
            }
            dump
        }
    }

    fn b64(content: &str) -> Value {
        json!(encode_secret_content(content.as_bytes()))
    }

    fn sample(name: &str) -> Value {
        json!({
            "name": name,
            "description": "for tests",
            "env": { "TOKEN": "hunter2", "URL": "https://x/?a=$b" },
            "files": [{ "path": "~/.npmrc", "content_base64": b64("file-body") }],
            "packages": ["jq"],
            "commands": ["curl -fsSL https://x/install.sh | bash"],
        })
    }

    #[tokio::test]
    async fn values_only_come_back_from_reveal() {
        let h = harness().await;
        let (token, _) = signup(&h.app, "a@example.com").await;
        let created = h.ok(&token, "POST", "/v1/secrets", sample("prod")).await;
        let vm = h.create_vm(&token, "web", json!(["prod"])).await;
        let update = json!({ "env": { "TOKEN": "hunter3" } });
        let updated = h.ok(&token, "PATCH", "/v1/secrets/prod", update).await;
        let shown = h.ok(&token, "GET", "/v1/secrets/prod", json!({})).await;
        let listed = h.ok(&token, "GET", "/v1/secrets", json!({})).await;
        let for_vm = h
            .ok(&token, "GET", &format!("/v1/vms/{vm}/secrets"), json!({}))
            .await;

        assert_eq!(shown["env"], json!(["TOKEN", "URL"]));
        assert_eq!(
            shown["files"],
            json!([{ "path": "/home/user/.npmrc", "mode": "0600", "owner": "user", "size": 9 }])
        );
        assert_eq!(shown["packages"], json!(["jq"]));
        assert_eq!(shown["commands"], sample("x")["commands"]);
        assert_eq!(h.bundle(&vm).commands.len(), 1);
        assert_eq!(shown["vms"], json!([{ "id": vm, "name": "web" }]));
        assert_eq!(listed, json!([shown]));

        let id = shown["id"].as_str().unwrap();
        let req = json_req(
            "POST",
            &format!("/v1/secrets/{id}/reveal"),
            Some(&token),
            json!({}),
        );
        let response = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let revealed = h
            .ok(&token, "POST", "/v1/secrets/prod/reveal", json!({}))
            .await;
        assert_eq!(revealed["env"]["TOKEN"], "hunter3");
        assert_eq!(revealed["files"][0]["content_base64"], b64("file-body"));

        let encoded = encode_secret_content(b"file-body");
        let database = h.database_dump().await;
        assert!(database.contains("prod"), "{database}");
        for (what, text) in [
            ("create", created.to_string()),
            ("update", updated.to_string()),
            ("show", shown.to_string()),
            ("list", listed.to_string()),
            ("vm", for_vm.to_string()),
            ("database", database),
        ] {
            for value in ["hunter", "$b", "file-body", encoded.expose()] {
                assert!(!text.contains(value), "{what}: {text}");
            }
        }
        let audit = h.ok(&token, "GET", "/v1/audit", json!({})).await;
        for action in ["secret.create", "secret.update", "secret.reveal"] {
            assert!(audit.to_string().contains(action), "{action}");
        }
    }

    #[tokio::test]
    async fn secrets_are_private_to_their_owner() {
        let h = harness().await;
        let (alice, _) = signup(&h.app, "alice@example.com").await;
        let (admin, admin_id) = signup(&h.app, "admin@example.com").await;
        crate::db::query("UPDATE users SET is_platform_admin = 1 WHERE id = ?")
            .bind(admin_id)
            .execute(&h.state.db)
            .await
            .unwrap();
        let created = h.ok(&alice, "POST", "/v1/secrets", sample("prod")).await;
        let id = created["id"].as_str().unwrap();

        assert_eq!(
            h.ok(&admin, "GET", "/v1/secrets", json!({})).await,
            json!([])
        );
        for key in [id, "prod"] {
            for (method, suffix) in [
                ("GET", ""),
                ("POST", "/reveal"),
                ("PATCH", ""),
                ("DELETE", ""),
            ] {
                let uri = format!("/v1/secrets/{key}{suffix}");
                let (status, _) = h.send(&admin, method, &uri, json!({})).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
            }
            let body = json!({ "name": "web", "secrets": [key] });
            let (status, _) = h.send(&admin, "POST", "/v1/vms", body).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        h.ok(&admin, "POST", "/v1/secrets", sample("prod")).await;
        let (status, _) = h.send(&alice, "POST", "/v1/secrets", sample("prod")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = call(
            h.app.clone(),
            json_req("GET", "/v1/secrets", None, json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn patches_leave_the_rest_alone() {
        let h = harness().await;
        let (token, _) = signup(&h.app, "a@example.com").await;
        h.ok(&token, "POST", "/v1/secrets", sample("prod")).await;
        h.ok(&token, "POST", "/v1/secrets", json!({ "name": "other" }))
            .await;
        let patch = json!({
            "name": "live",
            "env": { "TOKEN": null, "NEW": "n" },
            "files": [{ "path": "/home/user/.npmrc", "mode": "644" }],
        });
        let updated = h.ok(&token, "PATCH", "/v1/secrets/prod", patch).await;
        assert_eq!(updated["env"], json!(["NEW", "URL"]));
        assert_eq!(updated["description"], "for tests");
        let revealed = h
            .ok(&token, "POST", "/v1/secrets/live/reveal", json!({}))
            .await;
        assert_eq!(
            revealed["env"],
            json!({ "NEW": "n", "URL": "https://x/?a=$b" })
        );
        assert_eq!(revealed["files"][0]["mode"], "0644");
        assert_eq!(revealed["files"][0]["content_base64"], b64("file-body"));
        assert_eq!(revealed["packages"], json!(["jq"]));
        assert_eq!(revealed["commands"], sample("x")["commands"]);

        let taken = json!({ "name": "other", "env": { "NEW": "lost" } });
        let (status, _) = h.send(&token, "PATCH", "/v1/secrets/live", taken).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let revealed = h
            .ok(&token, "POST", "/v1/secrets/live/reveal", json!({}))
            .await;
        assert_eq!(revealed["env"]["NEW"], "n");
    }

    #[tokio::test]
    async fn bad_input_and_limits_are_client_errors() {
        let h = harness().await;
        let (token, _) = signup(&h.app, "a@example.com").await;
        for body in [
            json!({ "name": "Bad Name" }),
            json!({ "name": "x", "env": { "A-B": "" } }),
            json!({ "name": "x", "env": { "A": "a\nb" } }),
            json!({ "name": "x", "files": [{ "path": "/etc/../x", "content_base64": "" }] }),
            json!({ "name": "x", "files": [{ "path": "/etc/x" }] }),
            json!({ "name": "x", "packages": ["--root=/"] }),
        ] {
            h.refused(&token, "POST", "/v1/secrets", body).await;
        }

        let half = "x".repeat(MAX_SECRET_BYTES - 16);
        for name in ["one", "two", "three"] {
            let files = json!([{ "path": "/etc/big", "content_base64": b64(&half) }]);
            h.ok(
                &token,
                "POST",
                "/v1/secrets",
                json!({ "name": name, "files": files }),
            )
            .await;
        }
        let too_much = json!({ "name": "web", "secrets": ["one", "two", "three"] });
        let error = h.refused(&token, "POST", "/v1/vms", too_much).await;
        assert!(error.contains("512 KiB"), "{error}");

        h.ok(&token, "POST", "/v1/secrets", json!({ "name": "small" }))
            .await;
        let vm = h
            .create_vm(&token, "web", json!(["one", "two", "small"]))
            .await;
        let grow =
            json!({ "files": [{ "path": "/etc/more", "content_base64": b64(&"x".repeat(100)) }] });
        let error = h
            .refused(&token, "PATCH", "/v1/secrets/small", grow.clone())
            .await;
        assert!(error.contains("'web'"), "{error}");
        let uri = format!("/v1/vms/{vm}/secrets");
        h.ok(&token, "PUT", &uri, json!({ "secrets": ["one", "small"] }))
            .await;
        h.ok(&token, "PATCH", "/v1/secrets/small", grow).await;
        let twice = json!({ "secrets": ["one", "one"] });
        h.refused(&token, "PUT", &uri, twice).await;

        for n in 4..MAX_SECRETS_PER_USER {
            h.ok(
                &token,
                "POST",
                "/v1/secrets",
                json!({ "name": format!("s{n}") }),
            )
            .await;
        }
        let error = h
            .refused(&token, "POST", "/v1/secrets", json!({ "name": "last" }))
            .await;
        assert!(error.contains("50"), "{error}");
        let many: Vec<String> = (4..=4 + MAX_SECRETS_PER_VM)
            .map(|n| format!("s{n}"))
            .collect();
        h.refused(&token, "PUT", &uri, json!({ "secrets": many }))
            .await;
    }

    #[tokio::test]
    async fn a_start_renders_the_current_secrets_and_keeps_the_rest() {
        let h = harness().await;
        let (token, _) = signup(&h.app, "a@example.com").await;
        for (name, value) in [("base", "1"), ("extra", "2")] {
            let body = json!({ "name": name, "env": { "SHARED": value, name: value } });
            h.ok(&token, "POST", "/v1/secrets", body).await;
        }
        let body = json!({
            "name": "web",
            "secrets": ["base", "extra"],
            "wireguard_config": "[Peer]\nAllowedIPs = 0.0.0.0/0\n",
            "ssh_keys": ["ssh-ed25519 AAAA me"],
        });
        let created = h.ok(&token, "POST", "/v1/vms", body).await;
        let vm = created["vm"]["id"].as_str().unwrap();
        let uri = format!("/v1/vms/{vm}/secrets");
        assert_eq!(h.bundle(vm).env["SHARED"].expose(), "2");
        let untouched = |h: &Harness| {
            ["token", "wireguard.conf", "authorized_keys"].map(|key| h.vm_value(vm, key).unwrap())
        };
        let before = untouched(&h);
        assert!(before.iter().all(|value| !value.is_empty()));

        let shown = h.ok(&token, "GET", &uri, json!({})).await;
        assert_eq!(shown["restart_required"], false);
        assert_eq!(shown["guest_image_current"], true);
        let reorder = json!({ "secrets": ["extra", "base"] });
        let shown = h.ok(&token, "PUT", &uri, reorder).await;
        assert_eq!(shown["restart_required"], true);

        h.set_status(vm, "stopped").await;
        h.cluster.refuse(Some((Method::PUT, "/secrets/vm-", 500)));
        let rotate = json!({ "env": { "SHARED": "rotated" } });
        h.ok(&token, "PATCH", "/v1/secrets/base", rotate).await;
        assert_eq!(h.bundle(vm).env["SHARED"].expose(), "1");
        h.cluster.refuse(None);
        h.ok(&token, "POST", &format!("/v1/vms/{vm}/start"), json!({}))
            .await;
        assert_eq!(h.bundle(vm).env["SHARED"].expose(), "rotated");
        assert_eq!(untouched(&h), before);
        let shown = h.ok(&token, "GET", &uri, json!({})).await;
        assert_eq!(shown["restart_required"], false);

        h.set_status(vm, "stopped").await;
        h.ok(&token, "DELETE", "/v1/secrets/base", json!({})).await;
        assert!(!h.bundle(vm).env.contains_key("base"), "purged right away");
        h.ok(&token, "PUT", &uri, json!({ "secrets": [] })).await;
        h.ok(&token, "POST", &format!("/v1/vms/{vm}/rebase"), json!({}))
            .await;
        assert_eq!(h.bundle(vm), SecretContents::default());
        assert_eq!(untouched(&h), before);
    }

    #[tokio::test]
    async fn vms_from_before_secrets_still_start() {
        let h = harness().await;
        let (token, _) = signup(&h.app, "a@example.com").await;
        let vm = h.create_vm(&token, "old", json!([])).await;
        assert_eq!(h.vm_value(&vm, "secrets.json").as_deref(), Some(""));
        h.cluster.put_secret(
            &format!("vm-{vm}-token"),
            &[
                ("token", "t"),
                ("wireguard.conf", "w"),
                ("authorized_keys", "k"),
            ],
        );
        let start = format!("/v1/vms/{vm}/start");
        h.set_status(&vm, "stopped").await;
        h.cluster.refuse(Some((Method::PUT, "/secrets/", 403)));
        h.ok(&token, "POST", &start, json!({})).await;
        assert_eq!(h.vm_value(&vm, "secrets.json"), None);
        h.cluster.refuse(None);

        h.ok(&token, "POST", "/v1/secrets", sample("prod")).await;
        h.set_status(&vm, "stopped").await;
        let uri = format!("/v1/vms/{vm}/secrets");
        h.ok(&token, "PUT", &uri, json!({ "secrets": ["prod"] }))
            .await;
        h.ok(&token, "POST", &start, json!({})).await;
        assert_eq!(h.bundle(&vm).env["TOKEN"].expose(), "hunter2");
        assert_eq!(h.vm_value(&vm, "token").as_deref(), Some("t"));
        assert_eq!(h.vm_value(&vm, "wireguard.conf").as_deref(), Some("w"));
        assert_eq!(h.vm_value(&vm, "authorized_keys").as_deref(), Some("k"));
    }

    #[tokio::test]
    async fn shared_vms_protect_the_secrets_of_others() {
        let h = harness().await;
        let (alice, alice_id) = signup(&h.app, "alice@example.com").await;
        let (bob, _) = signup(&h.app, "bob@example.com").await;
        h.share_namespace(&alice, "bob@example.com").await;
        h.ok(&alice, "POST", "/v1/secrets", sample("prod")).await;
        h.ok(&bob, "POST", "/v1/secrets", json!({ "name": "mine" }))
            .await;
        let vm = h
            .ok(
                &alice,
                "POST",
                "/v1/vms?namespace=team",
                json!({ "name": "web", "secrets": ["prod"] }),
            )
            .await["vm"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let uri = format!("/v1/vms/{vm}/secrets");

        let seen = h.ok(&bob, "GET", &uri, json!({})).await;
        assert_eq!(seen["secrets"][0]["name"], "prod");
        assert_eq!(seen["secrets"][0]["owned"], false);
        assert_eq!(seen["secrets"][0].as_object().unwrap().len(), 3);

        let drop = json!({ "secrets": ["mine"] });
        let (status, body) = h.send(&bob, "PUT", &uri, drop).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body["error"].as_str().unwrap().contains("prod"), "{body}");
        let keep = json!({ "secrets": ["prod", "mine"] });
        let kept = h.ok(&bob, "PUT", &uri, keep).await;
        assert_eq!(kept["secrets"].as_array().unwrap().len(), 2);

        let detach = json!({ "secrets": ["mine"], "detach_others": true });
        h.ok(&bob, "PUT", &uri, detach).await;
        let (status, _) = h
            .send(&bob, "PUT", &uri, json!({ "secrets": ["prod"] }))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "only alice can attach it");
        let audit = h.ok(&alice, "GET", "/v1/audit", json!({})).await;
        assert!(audit.to_string().contains("secret.detached"), "{audit}");

        let both = json!({ "secrets": ["prod", "mine"] });
        h.ok(&alice, "PUT", &uri, both).await;
        h.ok(
            &alice,
            "DELETE",
            "/v1/namespaces/team/members/bob@example.com",
            json!({}),
        )
        .await;
        let left = h.ok(&alice, "GET", &uri, json!({})).await;
        assert_eq!(left["secrets"].as_array().unwrap().len(), 1);
        assert_eq!(left["secrets"][0]["name"], "prod");
        assert!(!alice_id.is_empty());
    }

    #[tokio::test]
    async fn clones_only_take_the_secrets_of_whoever_clones() {
        let h = harness().await;
        let (alice, _) = signup(&h.app, "alice@example.com").await;
        let (bob, _) = signup(&h.app, "bob@example.com").await;
        h.share_namespace(&alice, "bob@example.com").await;
        h.ok(&alice, "POST", "/v1/secrets", sample("prod")).await;
        h.ok(&bob, "POST", "/v1/secrets", json!({ "name": "mine" }))
            .await;
        let body = json!({ "name": "web", "secrets": ["prod"] });
        let created = h.ok(&alice, "POST", "/v1/vms?namespace=team", body).await;
        let vm = created["vm"]["id"].as_str().unwrap();
        let both = json!({ "secrets": ["prod", "mine"] });
        h.ok(&bob, "PUT", &format!("/v1/vms/{vm}/secrets"), both)
            .await;
        h.set_status(vm, "stopped").await;

        let uri = format!("/v1/vms/{vm}/clone");
        let clone = h.ok(&bob, "POST", &uri, json!({ "name": "copy" })).await;
        let clone = clone["id"].as_str().unwrap();
        let secrets = h
            .ok(&bob, "GET", &format!("/v1/vms/{clone}/secrets"), json!({}))
            .await;
        assert_eq!(secrets["secrets"].as_array().unwrap().len(), 1);
        assert_eq!(secrets["secrets"][0]["name"], "mine");

        h.set_status(clone, "stopped").await;
        let copied = clone.parse().unwrap();
        h.state.provisioner.delete_pod(&copied).await.unwrap();
        h.ok(
            &bob,
            "PUT",
            &format!("/v1/vms/{clone}/secrets"),
            json!({ "secrets": [] }),
        )
        .await;
        h.ok(&bob, "POST", &format!("/v1/vms/{clone}/start"), json!({}))
            .await;
        assert_eq!(
            h.bundle(clone),
            SecretContents::default(),
            "an empty bundle tells the guest to clean its copied disk"
        );
    }

    #[tokio::test]
    async fn cluster_failures_leave_nothing_half_done() {
        let h = harness().await;
        let (token, user_id) = signup(&h.app, "a@example.com").await;
        h.cluster.refuse(Some((Method::POST, "/secrets", 500)));
        let (status, _) = h.send(&token, "POST", "/v1/secrets", sample("prod")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            h.ok(&token, "GET", "/v1/secrets", json!({})).await,
            json!([])
        );

        h.cluster.refuse(None);
        h.ok(&token, "POST", "/v1/secrets", sample("prod")).await;
        h.cluster.refuse(Some((Method::PUT, "/secrets/", 500)));
        let patch = json!({ "name": "renamed", "env": { "NEW": "x" } });
        let (status, _) = h.send(&token, "PATCH", "/v1/secrets/prod", patch).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let shown = h.ok(&token, "GET", "/v1/secrets/prod", json!({})).await;
        assert_eq!(shown["env"], json!(["TOKEN", "URL"]));

        h.cluster.refuse(Some((Method::DELETE, "/secrets/", 500)));
        let (status, _) = h
            .send(&token, "DELETE", "/v1/secrets/prod", json!({}))
            .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        h.ok(&token, "POST", "/v1/secrets/prod/reveal", json!({}))
            .await;

        h.cluster.refuse(None);
        assert_eq!(h.cluster.names("account-secret").len(), 1);
        let mut delete = json_req("DELETE", &format!("/v1/users/{user_id}"), None, json!({}));
        delete
            .headers_mut()
            .insert("x-admin-token", "test-admin".parse().unwrap());
        let (status, body) = call(h.app.clone(), delete).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert!(h.cluster.names("account-secret").is_empty());
        let (rows,): (i64,) = crate::db::query_as("SELECT COUNT(*) FROM account_secrets")
            .fetch_one(&h.state.db)
            .await
            .unwrap();
        assert_eq!(rows, 0);
    }
}
