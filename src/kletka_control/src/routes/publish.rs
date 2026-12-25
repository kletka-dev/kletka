use axum::Json;
use axum::extract::{Path, State};
use kletka_types::{MAX_PUBLICATIONS_PER_VM, Publication, PublishRequest};
use rand::RngExt as _;

use crate::audit::{self, Event, RequestMeta};
use crate::auth::UserContext;
use crate::error::{ApiError, ApiResult};
use crate::publish::PublishDomain;
use crate::routes::vms::find_vm;
use crate::state::AppState;

const NAME_ATTEMPTS: usize = 8;
const SUFFIX_LEN: usize = 8;
const SUFFIX_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct PublicationRow {
    name: String,
    port: i64,
    created_at: i64,
}

impl PublicationRow {
    fn to_wire(&self, domain: &PublishDomain) -> ApiResult<Publication> {
        Ok(Publication {
            name: self.name.clone(),
            url: domain.url(&self.name),
            port: self
                .port
                .try_into()
                .map_err(|_| ApiError::internal("corrupt published port"))?,
            created_at: crate::db::timestamp(self.created_at),
        })
    }
}

fn random_name() -> String {
    let mut rng = rand::rng();
    let suffix: String = (0..SUFFIX_LEN)
        .map(|_| SUFFIX_ALPHABET[rng.random_range(0..SUFFIX_ALPHABET.len())] as char)
        .collect();
    format!("{}-{suffix}", kletka::name_gen::generate_name())
}

async fn publish_port(
    db: &sqlx::AnyPool,
    vm_id: &str,
    port: u16,
    user_id: &uuid::Uuid,
    mut next_name: impl FnMut() -> String,
) -> ApiResult<(PublicationRow, bool)> {
    for _ in 0..NAME_ATTEMPTS {
        let mut tx = db.begin().await?;
        let locked = crate::db::query("UPDATE vms SET name = name WHERE id = ?")
            .bind(vm_id.to_string())
            .execute(&mut *tx)
            .await?;
        if locked.rows_affected() == 0 {
            return Err(ApiError::not_found("the vm was destroyed"));
        }
        let rows: Vec<PublicationRow> = crate::db::query_as(
            "SELECT name, port, created_at FROM publications WHERE vm_id = ?",
        )
        .bind(vm_id.to_string())
        .fetch_all(&mut *tx)
        .await?;
        if let Some(row) = rows.iter().find(|row| row.port == i64::from(port)) {
            return Ok((row.clone(), false));
        }
        if rows.len() >= MAX_PUBLICATIONS_PER_VM {
            return Err(ApiError::conflict(format!(
                "this vm already has {} published ports (max {MAX_PUBLICATIONS_PER_VM}); \
                 unpublish one first",
                rows.len()
            )));
        }
        let row = PublicationRow {
            name: next_name(),
            port: i64::from(port),
            created_at: crate::db::now(),
        };
        let insert = crate::db::query(
            "INSERT INTO publications (name, vm_id, port, created_by, created_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(row.name.clone())
        .bind(vm_id.to_string())
        .bind(row.port)
        .bind(user_id.to_string())
        .bind(row.created_at)
        .execute(&mut *tx)
        .await;
        if crate::db::is_unique_violation(&insert) {
            continue;
        }
        insert?;
        tx.commit().await?;
        return Ok((row, true));
    }
    Err(ApiError::internal("could not pick a unique published name"))
}

pub async fn create(
    State(state): State<AppState>,
    user: UserContext,
    meta: RequestMeta,
    Path(id): Path<String>,
    Json(req): Json<PublishRequest>,
) -> ApiResult<Json<Publication>> {
    let vm = find_vm(&state.db, &user, &id).await?;
    let domain = state.publish.require_domain()?;
    if req.port == 0 {
        return Err(ApiError::bad_request("the port must be between 1 and 65535"));
    }
    if vm.nat == 0 {
        return Err(ApiError::bad_request(
            "publishing needs NAT networking; this VM was created without it",
        ));
    }
    let (row, created) =
        publish_port(&state.db, &vm.id, req.port, &user.user_id, random_name).await?;
    if created {
        audit::record(
            &state.db,
            Event::user(user.user_id, "vm.publish", &meta)
                .for_vm(&vm)
                .detail(serde_json::json!({ "port": req.port, "name": row.name })),
        )
        .await;
    }
    Ok(Json(row.to_wire(domain)?))
}

pub async fn list(
    State(state): State<AppState>,
    user: UserContext,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<Publication>>> {
    let vm = find_vm(&state.db, &user, &id).await?;
    let domain = state.publish.require_domain()?;
    let rows: Vec<PublicationRow> = crate::db::query_as(
        "SELECT name, port, created_at FROM publications WHERE vm_id = ? ORDER BY port",
    )
    .bind(vm.id)
    .fetch_all(&state.db)
    .await?;
    rows.iter()
        .map(|row| row.to_wire(domain))
        .collect::<ApiResult<Vec<_>>>()
        .map(Json)
}

pub async fn delete(
    State(state): State<AppState>,
    user: UserContext,
    meta: RequestMeta,
    Path((id, key)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let vm = find_vm(&state.db, &user, &id).await?;
    let port = key.parse::<u16>().ok().map(i64::from);
    let row: Option<PublicationRow> = crate::db::query_as(
        "SELECT name, port, created_at FROM publications \
         WHERE vm_id = ? AND (port = ? OR name = ?)",
    )
    .bind(vm.id.clone())
    .bind(port.unwrap_or(0))
    .bind(key.clone())
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::not_found(format!(
            "'{key}' is not published on vm '{}'",
            vm.name
        )));
    };
    crate::db::query("DELETE FROM publications WHERE name = ?")
        .bind(row.name.clone())
        .execute(&state.db)
        .await?;
    audit::record(
        &state.db,
        Event::user(user.user_id, "vm.unpublish", &meta)
            .for_vm(&vm)
            .detail(serde_json::json!({ "port": row.port, "name": row.name })),
    )
    .await;
    Ok(Json(serde_json::json!({
        "unpublished": row.name,
        "port": row.port,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publish::Publisher;
    use crate::testing::{call, json_req, signup, test_state};
    use axum::http::StatusCode;
    use serde_json::json;

    async fn insert_vm(db: &sqlx::AnyPool, owner_id: &str, name: &str, nat: i64) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        crate::db::query(
            "INSERT INTO vms (id, namespace_id, name, nat, status, created_at) \
             VALUES (?, ?, ?, ?, 'running', 0)",
        )
        .bind(id.clone())
        .bind(owner_id.to_string())
        .bind(name.to_string())
        .bind(nat)
        .execute(db)
        .await
        .unwrap();
        id
    }

    fn enabled(state: AppState) -> AppState {
        state.with_publisher(Publisher::new(Some(
            PublishDomain::parse("apps.example.com").unwrap(),
        )))
    }

    #[test]
    fn names_are_random_dns_labels() {
        let names: std::collections::HashSet<String> = (0..500).map(|_| random_name()).collect();
        assert_eq!(names.len(), 500);
        for name in names {
            assert!(name.len() <= 63, "{name}");
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
            assert_eq!(name.rsplit('-').next().unwrap().len(), SUFFIX_LEN, "{name}");
        }
    }

    #[tokio::test]
    async fn publish_is_idempotent_listed_audited_and_removable() {
        let (state, _guard) = test_state().await;
        let state = enabled(state);
        let app = crate::router(state.clone());
        let (token, owner) = signup(&app, "pub@example.com").await;
        let vm = insert_vm(&state.db, &owner, "web", 1).await;
        let publish = |port: u32| {
            json_req("POST", "/v1/vms/web/publish", Some(&token), json!({ "port": port }))
        };

        let (status, first) = call(app.clone(), publish(8080)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let name = first["name"].as_str().unwrap().to_string();
        assert_eq!(first["url"], format!("https://{name}.apps.example.com"));
        let (_, again) = call(app.clone(), publish(8080)).await;
        assert_eq!(first, again);
        let (_, other) = call(app.clone(), publish(3000)).await;
        assert_ne!(first["name"], other["name"]);
        assert_eq!(call(app.clone(), publish(0)).await.0, StatusCode::BAD_REQUEST);

        let get = |uri: &str| json_req("GET", uri, Some(&token), json!({}));
        let (_, listed) = call(app.clone(), get(&format!("/v1/vms/{vm}/publish"))).await;
        assert_eq!(listed, json!([other, first]));

        let delete =
            |key: &str| json_req("DELETE", &format!("/v1/vms/web/publish/{key}"), Some(&token), json!({}));
        assert_eq!(call(app.clone(), delete("8080")).await.0, StatusCode::OK);
        assert_eq!(call(app.clone(), delete("8080")).await.0, StatusCode::NOT_FOUND);
        let other_name = other["name"].as_str().unwrap();
        assert_eq!(call(app.clone(), delete(other_name)).await.0, StatusCode::OK);

        let (_, log) = call(app, get("/v1/audit?vm=web")).await;
        let actions: Vec<_> = log["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["action"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            actions,
            ["vm.unpublish", "vm.unpublish", "vm.publish", "vm.publish"]
        );
    }

    #[tokio::test]
    async fn publish_requires_access_to_the_vm() {
        let (state, _guard) = test_state().await;
        let state = enabled(state);
        let app = crate::router(state.clone());
        let (token, owner) = signup(&app, "owner@example.com").await;
        let (stranger, _) = signup(&app, "stranger@example.com").await;
        let vm = insert_vm(&state.db, &owner, "web", 1).await;
        let base = format!("/v1/vms/{vm}/publish");
        let body = json!({ "port": 80 });
        call(app.clone(), json_req("POST", &base, Some(&token), body.clone())).await;

        for (method, uri) in [
            ("POST", base.clone()),
            ("GET", base.clone()),
            ("DELETE", format!("{base}/80")),
        ] {
            let request = |token| json_req(method, &uri, token, body.clone());
            assert_eq!(call(app.clone(), request(None)).await.0, StatusCode::UNAUTHORIZED);
            assert_eq!(
                call(app.clone(), request(Some(&stranger))).await.0,
                StatusCode::NOT_FOUND
            );
        }
    }

    #[tokio::test]
    async fn publish_without_a_domain_names_the_setting() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let (token, owner) = signup(&app, "off@example.com").await;
        insert_vm(&state.db, &owner, "web", 1).await;
        let (status, body) = call(
            app,
            json_req("POST", "/v1/vms/web/publish", Some(&token), json!({ "port": 80 })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            body["error"].as_str().unwrap().contains("KLETKA_PUBLISH_DOMAIN"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn publish_needs_nat_and_is_capped_per_vm() {
        let (state, _guard) = test_state().await;
        let state = enabled(state);
        let app = crate::router(state.clone());
        let (token, owner) = signup(&app, "cap@example.com").await;
        insert_vm(&state.db, &owner, "island", 0).await;
        insert_vm(&state.db, &owner, "web", 1).await;
        let publish = |vm: &str, port: usize| {
            json_req(
                "POST",
                &format!("/v1/vms/{vm}/publish"),
                Some(&token),
                json!({ "port": port }),
            )
        };
        assert_eq!(
            call(app.clone(), publish("island", 80)).await.0,
            StatusCode::BAD_REQUEST
        );
        for port in 1..=MAX_PUBLICATIONS_PER_VM {
            assert_eq!(call(app.clone(), publish("web", port)).await.0, StatusCode::OK);
        }
        assert_eq!(call(app.clone(), publish("web", 1)).await.0, StatusCode::OK);
        assert_eq!(call(app, publish("web", 9999)).await.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn name_collisions_retry_and_rows_cascade_with_the_vm() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let (_, owner) = signup(&app, "retry@example.com").await;
        let user: uuid::Uuid = owner.parse().unwrap();
        let vm = insert_vm(&state.db, &owner, "web", 1).await;

        publish_port(&state.db, &vm, 80, &user, || "taken".into())
            .await
            .unwrap();
        let mut names = ["taken", "taken", "free"].into_iter();
        let (row, created) = publish_port(&state.db, &vm, 81, &user, || {
            names.next().unwrap().to_string()
        })
        .await
        .unwrap();
        assert!(created);
        assert_eq!(row.name, "free");
        assert!(
            publish_port(&state.db, &vm, 82, &user, || "taken".into())
                .await
                .is_err()
        );

        crate::db::query("DELETE FROM vms WHERE id = ?")
            .bind(vm)
            .execute(&state.db)
            .await
            .unwrap();
        let left: i64 = crate::db::query_scalar("SELECT COUNT(*) FROM publications")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }
}
