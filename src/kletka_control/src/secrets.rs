//! Account secrets. The database only knows what a secret is made of; the values live in one
//! Kubernetes Secret per account secret, and merged in the Secret of each VM they are attached to.

use std::collections::{BTreeMap, HashSet};

use kletka_types::secrets::{
    MAX_SECRET_BUNDLE_BYTES, MAX_SECRET_ENV_BYTES, MAX_SECRETS_PER_USER, MAX_SECRETS_PER_VM,
    SecretContents, SecretInfo, SecretVm,
};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::k8s::StoredSecret;
use crate::routes::vms::VmRow;
use crate::state::AppState;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SecretRow {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub description: String,
    pub env_keys: String,
    pub files: String,
    pub packages: String,
    pub commands: String,
    pub env_bytes: i64,
    pub size_bytes: i64,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl SecretRow {
    pub fn uuid(&self) -> ApiResult<Uuid> {
        self.id
            .parse()
            .map_err(|_| ApiError::internal("corrupt secret id"))
    }

    pub fn owned_by(&self, user_id: &Uuid) -> bool {
        self.user_id == user_id.to_string()
    }

    fn info(&self, vms: Vec<SecretVm>) -> ApiResult<SecretInfo> {
        let corrupt = |_| ApiError::internal("corrupt secret metadata");
        Ok(SecretInfo {
            id: self.uuid()?,
            name: self.name.clone(),
            description: self.description.clone(),
            env: serde_json::from_str(&self.env_keys).map_err(corrupt)?,
            files: serde_json::from_str(&self.files).map_err(corrupt)?,
            packages: serde_json::from_str(&self.packages).map_err(corrupt)?,
            commands: serde_json::from_str(&self.commands).map_err(corrupt)?,
            size_bytes: self.size_bytes.max(0) as usize,
            vms,
            created_at: crate::db::timestamp(self.created_at),
            updated_at: crate::db::timestamp(self.updated_at),
        })
    }
}

/// The non-secret side of some contents, as the database keeps it.
struct Metadata {
    env_keys: String,
    files: String,
    packages: String,
    commands: String,
    env_bytes: i64,
    size_bytes: i64,
}

impl Metadata {
    fn of(contents: &SecretContents) -> Self {
        let json = |value: serde_json::Value| value.to_string();
        Self {
            env_keys: json(contents.env.keys().cloned().collect()),
            files: json(serde_json::json!(contents.file_infos())),
            packages: json(serde_json::json!(contents.packages)),
            commands: json(serde_json::json!(contents.commands)),
            env_bytes: contents.env_bytes() as i64,
            size_bytes: contents.size() as i64,
        }
    }
}

fn not_found(key: &str) -> ApiError {
    ApiError::not_found(format!("secret '{key}' not found"))
}

fn name_taken(name: &str) -> ApiError {
    ApiError::conflict(format!("you already have a secret named '{name}'"))
}

pub async fn find(db: &sqlx::AnyPool, user_id: &Uuid, key: &str) -> ApiResult<SecretRow> {
    crate::db::query_as("SELECT * FROM account_secrets WHERE user_id = ? AND (id = ? OR name = ?)")
        .bind(user_id.to_string())
        .bind(key.to_string())
        .bind(key.to_string())
        .fetch_optional(db)
        .await?
        .ok_or_else(|| not_found(key))
}

pub async fn list(db: &sqlx::AnyPool, user_id: &Uuid) -> ApiResult<Vec<SecretInfo>> {
    let rows: Vec<SecretRow> =
        crate::db::query_as("SELECT * FROM account_secrets WHERE user_id = ? ORDER BY name")
            .bind(user_id.to_string())
            .fetch_all(db)
            .await?;
    let attached: Vec<(String, String, String)> = crate::db::query_as(
        "SELECT vs.secret_id, v.id, v.name FROM vm_secrets vs \
         JOIN vms v ON v.id = vs.vm_id JOIN account_secrets s ON s.id = vs.secret_id \
         WHERE s.user_id = ? ORDER BY v.name, v.id",
    )
    .bind(user_id.to_string())
    .fetch_all(db)
    .await?;
    let mut vms: BTreeMap<String, Vec<SecretVm>> = BTreeMap::new();
    for (secret_id, id, name) in attached {
        vms.entry(secret_id).or_default().push(SecretVm {
            id: vm_uuid(&id)?,
            name,
        });
    }
    rows.iter()
        .map(|row| row.info(vms.remove(&row.id).unwrap_or_default()))
        .collect()
}

pub async fn info(db: &sqlx::AnyPool, row: &SecretRow) -> ApiResult<SecretInfo> {
    row.info(attached_vms(db, &row.id).await?)
}

fn vm_uuid(id: &str) -> ApiResult<Uuid> {
    id.parse().map_err(|_| ApiError::internal("corrupt vm id"))
}

pub async fn attached_vms(db: &sqlx::AnyPool, secret_id: &str) -> ApiResult<Vec<SecretVm>> {
    let rows: Vec<(String, String)> = crate::db::query_as(
        "SELECT v.id, v.name FROM vm_secrets vs JOIN vms v ON v.id = vs.vm_id \
         WHERE vs.secret_id = ? ORDER BY v.name, v.id",
    )
    .bind(secret_id.to_string())
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(id, name)| {
            Ok(SecretVm {
                id: vm_uuid(&id)?,
                name,
            })
        })
        .collect()
}

pub async fn create(
    state: &AppState,
    user_id: &Uuid,
    name: &str,
    description: &str,
    contents: &SecretContents,
) -> ApiResult<SecretRow> {
    let id = Uuid::new_v4();
    let metadata = Metadata::of(contents);
    let now = crate::db::now();
    let mut tx = state.db.begin().await?;
    let insert = crate::db::query(
        "INSERT INTO account_secrets (id, user_id, name, description, env_keys, files, packages, \
         commands, env_bytes, size_bytes, revision, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(user_id.to_string())
    .bind(name.to_string())
    .bind(description.to_string())
    .bind(metadata.env_keys)
    .bind(metadata.files)
    .bind(metadata.packages)
    .bind(metadata.commands)
    .bind(metadata.env_bytes)
    .bind(metadata.size_bytes)
    .bind(crate::k8s::FIRST_REVISION)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await;
    if crate::db::is_unique_violation(&insert) {
        return Err(name_taken(name));
    }
    insert?;
    let (count,): (i64,) =
        crate::db::query_as("SELECT COUNT(*) FROM account_secrets WHERE user_id = ?")
            .bind(user_id.to_string())
            .fetch_one(&mut *tx)
            .await?;
    if count > MAX_SECRETS_PER_USER as i64 {
        return Err(ApiError::bad_request(format!(
            "an account can have at most {MAX_SECRETS_PER_USER} secrets; delete one first"
        )));
    }
    tx.commit().await?;
    if let Err(err) = state
        .provisioner
        .create_account_secret(&id, user_id, contents)
        .await
    {
        let undone = crate::db::query("DELETE FROM account_secrets WHERE id = ?")
            .bind(id.to_string())
            .execute(&state.db)
            .await;
        if let Err(err) = undone {
            tracing::warn!(secret = %id, %err, "a secret without contents was left behind");
        }
        return Err(err);
    }
    find(&state.db, user_id, &id.to_string()).await
}

pub async fn read(state: &AppState, row: &SecretRow) -> ApiResult<StoredSecret> {
    state
        .provisioner
        .account_secret(&row.uuid()?)
        .await?
        .ok_or_else(|| {
            ApiError::conflict(format!(
                "the contents of secret '{}' are gone from the cluster; detach it, or delete and \
                 create it again",
                row.name
            ))
        })
}

/// Refuses contents that would push a VM the secret is attached to over its limit, so that the
/// VM does not find out at its next start.
pub async fn check_attached_vms(
    db: &sqlx::AnyPool,
    row: &SecretRow,
    contents: &SecretContents,
) -> ApiResult<()> {
    for vm in attached_vms(db, &row.id).await? {
        let mut rows = attached(db, &vm.id.to_string()).await?;
        for other in rows.iter_mut().filter(|other| other.id == row.id) {
            other.env_bytes = contents.env_bytes() as i64;
            other.size_bytes = contents.size() as i64;
        }
        check_budget(&rows).map_err(|err| {
            ApiError::bad_request(format!(
                "{} (VM '{}' has this secret attached)",
                err.message, vm.name
            ))
        })?;
    }
    Ok(())
}

pub async fn store(
    state: &AppState,
    row: &SecretRow,
    stored: StoredSecret,
    contents: &SecretContents,
) -> ApiResult<()> {
    let revision = state
        .provisioner
        .replace_account_secret(&row.uuid()?, stored, contents)
        .await?;
    // A request that stored newer contents may have come here first.
    let metadata = Metadata::of(contents);
    crate::db::query(
        "UPDATE account_secrets SET env_keys = ?, files = ?, packages = ?, commands = ?, \
         env_bytes = ?, size_bytes = ?, revision = ?, updated_at = ? WHERE id = ? AND revision < ?",
    )
    .bind(metadata.env_keys)
    .bind(metadata.files)
    .bind(metadata.packages)
    .bind(metadata.commands)
    .bind(metadata.env_bytes)
    .bind(metadata.size_bytes)
    .bind(revision)
    .bind(crate::db::now())
    .bind(row.id.clone())
    .bind(revision)
    .execute(&state.db)
    .await?;
    Ok(())
}

pub async fn rename(
    db: &sqlx::AnyPool,
    row: &SecretRow,
    name: &str,
    description: &str,
) -> ApiResult<()> {
    let updated = crate::db::query(
        "UPDATE account_secrets SET name = ?, description = ?, updated_at = ? WHERE id = ?",
    )
    .bind(name.to_string())
    .bind(description.to_string())
    .bind(crate::db::now())
    .bind(row.id.clone())
    .execute(db)
    .await;
    if crate::db::is_unique_violation(&updated) {
        return Err(name_taken(name));
    }
    updated?;
    Ok(())
}

pub async fn delete(state: &AppState, row: &SecretRow) -> ApiResult<Vec<SecretVm>> {
    let vms = attached_vms(&state.db, &row.id).await?;
    state
        .provisioner
        .delete_account_secret(&row.uuid()?)
        .await?;
    crate::db::query("DELETE FROM account_secrets WHERE id = ?")
        .bind(row.id.clone())
        .execute(&state.db)
        .await?;
    let ids: Vec<Uuid> = vms.iter().map(|vm| vm.id).collect();
    sync_vms(state, &ids).await;
    Ok(vms)
}

/// Removes the stored contents of everything a user owns; the rows go with the user.
pub async fn delete_contents_of_user(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    user_id: &Uuid,
) -> ApiResult<Vec<Uuid>> {
    let vms: Vec<(String,)> = crate::db::query_as(
        "SELECT DISTINCT vs.vm_id FROM vm_secrets vs \
         JOIN account_secrets s ON s.id = vs.secret_id WHERE s.user_id = ?",
    )
    .bind(user_id.to_string())
    .fetch_all(&mut **tx)
    .await?;
    let secrets: Vec<(String,)> =
        crate::db::query_as("SELECT id FROM account_secrets WHERE user_id = ?")
            .bind(user_id.to_string())
            .fetch_all(&mut **tx)
            .await?;
    for (id,) in secrets {
        let id = id
            .parse()
            .map_err(|_| ApiError::internal("corrupt secret id"))?;
        state.provisioner.delete_account_secret(&id).await?;
    }
    vms.iter().map(|(id,)| vm_uuid(id)).collect()
}

pub async fn attached<'e, E>(db: E, vm_id: &str) -> ApiResult<Vec<SecretRow>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    Ok(crate::db::query_as(
        "SELECT s.* FROM vm_secrets vs JOIN account_secrets s ON s.id = vs.secret_id \
         WHERE vs.vm_id = ? ORDER BY vs.position",
    )
    .bind(vm_id.to_string())
    .fetch_all(db)
    .await?)
}

/// Sizes are added up without looking for overlaps, which can only overestimate.
fn check_budget(rows: &[SecretRow]) -> ApiResult<()> {
    if rows.len() > MAX_SECRETS_PER_VM {
        return Err(ApiError::bad_request(format!(
            "a VM can have at most {MAX_SECRETS_PER_VM} secrets attached (got {})",
            rows.len()
        )));
    }
    let total = |size: fn(&SecretRow) -> i64| rows.iter().map(size).sum::<i64>().max(0) as usize;
    for (bytes, max, what) in [
        (
            total(|row| row.env_bytes),
            MAX_SECRET_ENV_BYTES,
            "variables",
        ),
        (
            total(|row| row.size_bytes),
            MAX_SECRET_BUNDLE_BYTES,
            "contents",
        ),
    ] {
        if bytes > max {
            return Err(ApiError::bad_request(format!(
                "the {what} of all secrets attached to a VM are limited to {} KiB (got {} KiB)",
                max / 1024,
                bytes.div_ceil(1024)
            )));
        }
    }
    Ok(())
}

/// Turns ids and names into rows, in order. Names mean the caller's own secrets first; `current`
/// lets a VM keep secrets of other users that it already has.
async fn resolve(
    db: &sqlx::AnyPool,
    user_id: &Uuid,
    keys: &[String],
    current: &[SecretRow],
) -> ApiResult<Vec<SecretRow>> {
    let mut rows: Vec<SecretRow> = Vec::with_capacity(keys.len());
    let mut seen = HashSet::new();
    for key in keys {
        let key = key.trim();
        let row = match find(db, user_id, key).await {
            Ok(row) => row,
            Err(err) => current
                .iter()
                .find(|row| row.id == key || row.name == key)
                .cloned()
                .ok_or(err)?,
        };
        if !seen.insert(row.id.clone()) {
            return Err(ApiError::bad_request(format!(
                "the secret '{}' is listed twice",
                row.name
            )));
        }
        rows.push(row);
    }
    check_budget(&rows)?;
    Ok(rows)
}

pub async fn resolve_own(
    db: &sqlx::AnyPool,
    user_id: &Uuid,
    keys: &[String],
) -> ApiResult<Vec<SecretRow>> {
    resolve(db, user_id, keys, &[]).await
}

pub async fn attach_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    vm_id: &str,
    rows: &[SecretRow],
) -> ApiResult<()> {
    crate::db::query("DELETE FROM vm_secrets WHERE vm_id = ?")
        .bind(vm_id.to_string())
        .execute(&mut **tx)
        .await?;
    for (position, row) in rows.iter().enumerate() {
        crate::db::query("INSERT INTO vm_secrets (vm_id, secret_id, position) VALUES (?, ?, ?)")
            .bind(vm_id.to_string())
            .bind(row.id.clone())
            .bind(position as i64)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

pub struct Replaced {
    pub rows: Vec<SecretRow>,
    pub attached: Vec<SecretRow>,
    pub detached: Vec<SecretRow>,
}

pub async fn replace_attachments(
    db: &sqlx::AnyPool,
    user_id: &Uuid,
    vm: &VmRow,
    keys: &[String],
    detach_others: bool,
) -> ApiResult<Replaced> {
    let rows = resolve(db, user_id, keys, &attached(db, &vm.id).await?).await?;
    let mut tx = db.begin().await?;
    let current = attached(&mut *tx, &vm.id).await?;
    let missing_from = |from: &[SecretRow], row: &SecretRow| !from.iter().any(|r| r.id == row.id);
    let without = |rows: &[SecretRow], from: &[SecretRow]| -> Vec<SecretRow> {
        rows.iter()
            .filter(|row| missing_from(from, row))
            .cloned()
            .collect()
    };
    let detached = without(&current, &rows);
    let newly = without(&rows, &current);
    if let Some(row) = newly.iter().find(|row| !row.owned_by(user_id)) {
        return Err(not_found(&row.name));
    }
    let others: Vec<&str> = detached
        .iter()
        .filter(|row| !row.owned_by(user_id))
        .map(|row| row.name.as_str())
        .collect();
    if !others.is_empty() && !detach_others {
        return Err(ApiError::conflict(format!(
            "this would detach secrets that another user attached ({}), and only they can attach \
             them again; list them too, or set detach_others",
            others.join(", ")
        )));
    }
    attach_tx(&mut tx, &vm.id, &rows).await?;
    tx.commit().await?;
    Ok(Replaced {
        rows,
        attached: newly,
        detached,
    })
}

/// Identifies what a VM was started with, without saying anything about the values.
fn fingerprint(rows: &[SecretRow]) -> String {
    rows.iter()
        .map(|row| format!("{}:{}", row.id, row.revision))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn restart_required(vm: &VmRow, rows: &[SecretRow]) -> bool {
    matches!(vm.status.as_str(), "running" | "pending" | "rebasing")
        && vm.applied_secrets.as_deref().unwrap_or_default() != fingerprint(rows)
}

pub struct Rendered {
    pub contents: SecretContents,
    pub fingerprint: String,
}

pub async fn render(state: &AppState, rows: &[SecretRow]) -> ApiResult<Rendered> {
    let mut contents = SecretContents::default();
    for row in rows {
        contents.merge(read(state, row).await?.contents);
    }
    Ok(Rendered {
        contents,
        fingerprint: fingerprint(rows),
    })
}

/// What a VM about to start gets. `None` for a VM that never had secrets, whose guest then has
/// nothing to clean up either.
pub async fn render_for_start(state: &AppState, vm: &VmRow) -> ApiResult<Option<SecretContents>> {
    let rows = attached(&state.db, &vm.id).await?;
    if rows.is_empty() && vm.applied_secrets.is_none() {
        return Ok(None);
    }
    let rendered = render(state, &rows).await?;
    crate::db::query("UPDATE vms SET applied_secrets = ? WHERE id = ?")
        .bind(rendered.fingerprint)
        .bind(vm.id.clone())
        .execute(&state.db)
        .await?;
    Ok(Some(rendered.contents))
}

/// Brings the Secrets of VMs up to date ahead of their next start, so that values that were
/// removed or rotated do not linger there. Starting a VM renders them again in any case.
pub async fn sync_vms(state: &AppState, vm_ids: &[Uuid]) {
    for vm_id in vm_ids {
        let synced = async {
            let rows = attached(&state.db, &vm_id.to_string()).await?;
            let rendered = render(state, &rows).await?;
            state
                .provisioner
                .set_vm_secrets(vm_id, &rendered.contents)
                .await
        }
        .await;
        if let Err(err) = synced {
            tracing::warn!(vm = %vm_id, err = %err.message, "vm secrets not refreshed before its next start");
        }
    }
}

/// Carries over the attachments the cloning user owns. The rest is left behind, and since the
/// copied disk remembers what was applied to it, the clone removes those on its first boot.
pub async fn clone_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    user_id: &Uuid,
    src_id: &Uuid,
    dest_id: &Uuid,
) -> ApiResult<()> {
    let rows: Vec<SecretRow> = attached(&mut **tx, &src_id.to_string())
        .await?
        .into_iter()
        .filter(|row| row.owned_by(user_id))
        .collect();
    attach_tx(tx, &dest_id.to_string(), &rows).await?;
    crate::db::query(
        "UPDATE vms SET applied_secrets = '' WHERE id = ? AND EXISTS \
         (SELECT 1 FROM vms src WHERE src.id = ? AND src.applied_secrets IS NOT NULL)",
    )
    .bind(dest_id.to_string())
    .bind(src_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Someone who leaves a namespace takes their secrets with them.
pub async fn detach_member_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    namespace_id: &Uuid,
    user_id: &Uuid,
) -> ApiResult<Vec<Uuid>> {
    let vms: Vec<(String,)> = crate::db::query_as(
        "SELECT DISTINCT vs.vm_id FROM vm_secrets vs JOIN vms v ON v.id = vs.vm_id \
         JOIN account_secrets s ON s.id = vs.secret_id \
         WHERE v.namespace_id = ? AND s.user_id = ?",
    )
    .bind(namespace_id.to_string())
    .bind(user_id.to_string())
    .fetch_all(&mut **tx)
    .await?;
    crate::db::query(
        "DELETE FROM vm_secrets WHERE vm_id IN (SELECT id FROM vms WHERE namespace_id = ?) \
         AND secret_id IN (SELECT id FROM account_secrets WHERE user_id = ?)",
    )
    .bind(namespace_id.to_string())
    .bind(user_id.to_string())
    .execute(&mut **tx)
    .await?;
    vms.iter().map(|(id,)| vm_uuid(id)).collect()
}
