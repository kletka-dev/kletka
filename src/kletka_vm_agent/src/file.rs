use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{
    Router,
    routing::{get, post},
};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::reply::{json_error, json_ok, reader_body};
use crate::session::SessionState;
use kletka_types::{
    FILE_TRANSFER_CAP_MESSAGE, MAX_FILE_PULL_BYTES, MAX_FILE_PUSH_BYTES, MAX_UPLOAD_CHUNK_BYTES,
};

pub fn router(state: SessionState) -> Router {
    Router::new()
        .route("/internal/file/push/start", post(push_start))
        .route("/internal/file/push/chunk", post(push_chunk))
        .route("/internal/file/push/finish", post(push_finish))
        .route("/internal/file/push/abort", post(push_abort))
        .route("/internal/file/pull", get(pull))
        .with_state(state)
}

const UPLOAD_TTL: Duration = Duration::from_secs(60 * 60);

#[derive(Debug)]
pub struct UploadSlot {
    path: PathBuf,
    dst: String,
    sudo: bool,
    mode: Option<u32>,
    size: u64,
    received: u64,
    touched: SystemTime,
}

#[derive(Debug, Clone, Default)]
pub struct UploadRegistry {
    slots: Arc<Mutex<HashMap<String, UploadSlot>>>,
}

impl UploadRegistry {
    fn uploads_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("uploads")
    }

    pub async fn start(
        &self,
        data_dir: &Path,
        dst: String,
        sudo: bool,
        mode: Option<u32>,
        size: u64,
    ) -> Result<String, String> {
        let dir = Self::uploads_dir(data_dir);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|err| format!("cannot create the upload dir: {err}"))?;
        self.sweep(&dir).await;
        let id = uuid::Uuid::new_v4().to_string();
        let path = dir.join(format!("{id}.part"));
        tokio::fs::File::create(&path)
            .await
            .map_err(|err| format!("cannot stage the upload: {err}"))?;
        self.slots.lock().await.insert(
            id.clone(),
            UploadSlot {
                path,
                dst,
                sudo,
                mode,
                size,
                received: 0,
                touched: SystemTime::now(),
            },
        );
        Ok(id)
    }

    pub async fn staged(&self, id: &str) -> Option<(PathBuf, u64)> {
        self.slots
            .lock()
            .await
            .get(id)
            .map(|slot| (slot.path.clone(), slot.received))
    }

    pub async fn advance(&self, id: &str, appended: usize) {
        if let Some(slot) = self.slots.lock().await.get_mut(id) {
            slot.received += appended as u64;
            slot.touched = SystemTime::now();
        }
    }

    pub async fn discard(&self, id: &str) -> bool {
        match self.slots.lock().await.remove(id) {
            Some(slot) => {
                let _ = tokio::fs::remove_file(&slot.path).await;
                true
            }
            None => false,
        }
    }

    pub async fn take(&self, id: &str) -> Option<UploadSlot> {
        self.slots.lock().await.remove(id)
    }

    async fn sweep(&self, dir: &Path) {
        let now = SystemTime::now();
        self.slots.lock().await.retain(|_, slot| {
            let fresh = now.duration_since(slot.touched).unwrap_or(UPLOAD_TTL) < UPLOAD_TTL;
            if !fresh {
                let _ = std::fs::remove_file(&slot.path);
            }
            fresh
        });
        let mut entries = match tokio::fs::read_dir(dir).await {
            Ok(entries) => entries,
            Err(_) => return,
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if !entry.path().extension().is_some_and(|ext| ext == "part") {
                continue;
            }
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            let stale = now
                .duration_since(meta.modified().unwrap_or(now))
                .unwrap_or(UPLOAD_TTL)
                >= UPLOAD_TTL;
            if stale {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct PushStartQuery {
    pub vm: String,
    pub dst: String,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub mode: Option<u32>,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
pub struct PushChunkQuery {
    pub upload: String,
}

#[derive(Debug, Deserialize)]
pub struct PushFinishQuery {
    pub vm: String,
    pub upload: String,
}

#[derive(Debug, Deserialize)]
pub struct PushAbortQuery {
    pub upload: String,
}

pub fn validate_guest_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("guest path must be absolute: '{path}'"));
    }
    if path.contains("..") {
        return Err(format!("guest path must not contain '..': '{path}'"));
    }
    if path.contains('\0') {
        return Err("guest path contains null byte".to_string());
    }
    Ok(())
}

pub fn sh_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\"'\"'"))
}

pub fn push_remote_cmd(dst: &str, sudo: bool) -> String {
    if sudo {
        format!("sudo tee {} > /dev/null", sh_quote(dst))
    } else {
        format!("cat > {}", sh_quote(dst))
    }
}

pub fn pull_remote_cmd(src: &str, sudo: bool) -> String {
    if sudo {
        format!("sudo cat {}", sh_quote(src))
    } else {
        format!("cat {}", sh_quote(src))
    }
}

pub fn pull_size_cmd(src: &str, sudo: bool) -> String {
    let quoted = sh_quote(src);
    if sudo {
        format!("sudo test -r {quoted} && sudo stat -c %s {quoted}")
    } else {
        format!("test -r {quoted} && stat -c %s {quoted}")
    }
}

fn parse_upload_id(raw: &str) -> Option<uuid::Uuid> {
    uuid::Uuid::parse_str(raw).ok()
}

async fn push_start(
    State(state): State<SessionState>,
    Query(query): Query<PushStartQuery>,
    headers: HeaderMap,
) -> Response {
    if let Some(rejection) = state.reject_unauthorized(&headers) {
        return rejection;
    }
    if let Err(err) = validate_guest_path(&query.dst) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    if let Err(err) = crate::session::ssh_target(&state.data_dir, &query.vm) {
        return json_error(StatusCode::NOT_FOUND, err);
    }
    if query.size > MAX_FILE_PUSH_BYTES as u64 {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, FILE_TRANSFER_CAP_MESSAGE);
    }
    let upload = match state
        .uploads
        .start(
            &state.data_dir,
            query.dst.clone(),
            query.sudo,
            query.mode,
            query.size,
        )
        .await
    {
        Ok(upload) => upload,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    tracing::info!(
        node = %state.node_id,
        vm = %query.vm,
        dst = %query.dst,
        bytes = query.size,
        "file push staged"
    );
    json_ok(serde_json::json!({ "upload": upload }))
}

async fn push_chunk(
    State(state): State<SessionState>,
    Query(query): Query<PushChunkQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Some(rejection) = state.reject_unauthorized(&headers) {
        return rejection;
    }
    let Some(upload_id) = parse_upload_id(&query.upload) else {
        return json_error(StatusCode::BAD_REQUEST, "bad upload id");
    };
    if headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_UPLOAD_CHUNK_BYTES)
    {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "upload chunk exceeds the maximum chunk size",
        );
    }
    let Some((path, received)) = state.uploads.staged(&query.upload).await else {
        return json_error(
            StatusCode::NOT_FOUND,
            format!("unknown upload '{upload_id}'"),
        );
    };
    let mut file = match tokio::fs::OpenOptions::new().append(true).open(&path).await {
        Ok(file) => file,
        Err(_) => {
            state.uploads.discard(&query.upload).await;
            return json_error(StatusCode::NOT_FOUND, "upload expired");
        }
    };
    let mut stream = std::pin::pin!(body.into_data_stream());
    use futures_util::StreamExt as _;
    let mut appended: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            state.uploads.discard(&query.upload).await;
            return json_error(StatusCode::BAD_REQUEST, "cannot read the upload chunk");
        };
        if file.write_all(&chunk).await.is_err() {
            state.uploads.discard(&query.upload).await;
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot stage the upload chunk",
            );
        }
        appended += chunk.len() as u64;
        if received + appended > MAX_FILE_PUSH_BYTES as u64 {
            state.uploads.discard(&query.upload).await;
            return json_error(StatusCode::PAYLOAD_TOO_LARGE, FILE_TRANSFER_CAP_MESSAGE);
        }
    }
    if file.flush().await.is_err() {
        state.uploads.discard(&query.upload).await;
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot stage the upload chunk",
        );
    }
    state.uploads.advance(&query.upload, appended as usize).await;
    json_ok(serde_json::json!({ "received": received + appended }))
}

async fn push_finish(
    State(state): State<SessionState>,
    Query(query): Query<PushFinishQuery>,
    headers: HeaderMap,
) -> Response {
    if let Some(rejection) = state.reject_unauthorized(&headers) {
        return rejection;
    }
    let Some(upload_id) = parse_upload_id(&query.upload) else {
        return json_error(StatusCode::BAD_REQUEST, "bad upload id");
    };
    let Some(slot) = state.uploads.take(&query.upload).await else {
        return json_error(
            StatusCode::NOT_FOUND,
            format!("unknown upload '{upload_id}'"),
        );
    };
    if slot.received != slot.size {
        let _ = tokio::fs::remove_file(&slot.path).await;
        return json_error(
            StatusCode::BAD_REQUEST,
            format!(
                "upload incomplete: received {} of {} bytes",
                slot.received, slot.size
            ),
        );
    }
    let (target, _record) = match crate::session::ssh_target(&state.data_dir, &query.vm) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = tokio::fs::remove_file(&slot.path).await;
            return json_error(StatusCode::NOT_FOUND, err);
        }
    };
    let staging = slot.path.clone();
    let installed = async {
        let staged = tokio::fs::File::open(&staging)
            .await
            .map_err(|err| format!("cannot reopen the staged upload: {err}"))?;
        let child = target
            .command(&push_remote_cmd(&slot.dst, slot.sudo))
            .stdin(Stdio::from(staged.into_std().await))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("spawn ssh: {err}"))?;
        let output = child
            .wait_with_output()
            .await
            .map_err(|err| format!("wait ssh: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("push failed: {}", stderr.trim()));
        }
        if let Some(mode) = slot.mode {
            let status = target
                .command(&format!("chmod {:o} {}", mode, sh_quote(&slot.dst)))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .map_err(|err| format!("spawn chmod: {err}"))?;
            if !status.success() {
                return Err("chmod failed".to_string());
            }
        }
        Ok(())
    }
    .await;
    let _ = tokio::fs::remove_file(&staging).await;
    match installed {
        Ok(()) => {
            tracing::info!(
                node = %state.node_id,
                vm = %query.vm,
                dst = %slot.dst,
                bytes = slot.received,
                "file push done"
            );
            json_ok(serde_json::json!({ "pushed": slot.dst, "bytes": slot.received }))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err),
    }
}

async fn push_abort(
    State(state): State<SessionState>,
    Query(query): Query<PushAbortQuery>,
    headers: HeaderMap,
) -> Response {
    if let Some(rejection) = state.reject_unauthorized(&headers) {
        return rejection;
    }
    let Some(upload_id) = parse_upload_id(&query.upload) else {
        return json_error(StatusCode::BAD_REQUEST, "bad upload id");
    };
    if state.uploads.discard(&query.upload).await {
        json_ok(serde_json::json!({ "aborted": true }))
    } else {
        json_error(
            StatusCode::NOT_FOUND,
            format!("unknown upload '{upload_id}'"),
        )
    }
}

async fn pull(
    State(state): State<SessionState>,
    Query(query): Query<PullQuery>,
    headers: HeaderMap,
) -> Response {
    if let Some(rejection) = state.reject_unauthorized(&headers) {
        return rejection;
    }
    if let Err(err) = validate_guest_path(&query.src) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    let (target, _record) = match crate::session::ssh_target(&state.data_dir, &query.vm) {
        Ok(pair) => pair,
        Err(err) => {
            return json_error(StatusCode::NOT_FOUND, err);
        }
    };

    let sized = match target
        .command(&pull_size_cmd(&query.src, query.sudo))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        Ok(output) => output,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("spawn ssh: {err}"),
            );
        }
    };
    if !sized.status.success() {
        let stderr = String::from_utf8_lossy(&sized.stderr);
        return json_error(
            StatusCode::NOT_FOUND,
            format!("pull failed: {}", stderr.trim()),
        );
    }
    let size = match String::from_utf8_lossy(&sized.stdout).trim().parse::<u64>() {
        Ok(size) => size,
        Err(_) => {
            return json_error(StatusCode::BAD_GATEWAY, "pull failed: unreadable file size");
        }
    };
    if size > MAX_FILE_PULL_BYTES as u64 {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, FILE_TRANSFER_CAP_MESSAGE);
    }

    let child = match target
        .command(&pull_remote_cmd(&query.src, query.sudo))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("spawn ssh: {err}"),
            );
        }
    };
    let Some(body) = child_stdout_body(child, size) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "ssh stdout unavailable");
    };
    tracing::info!(node = %state.node_id, vm = %query.vm, src = %query.src, bytes = size, "file pull streaming");
    let content_length = size.to_string();
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CONTENT_LENGTH, content_length.as_str()),
        ],
        body,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct PullQuery {
    pub vm: String,
    pub src: String,
    #[serde(default)]
    pub sudo: bool,
}

struct ChildStdout {
    _child: tokio::process::Child,
    stdout: tokio::io::Take<tokio::process::ChildStdout>,
}

impl AsyncRead for ChildStdout {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

fn child_stdout_body(mut child: tokio::process::Child, limit: u64) -> Option<Body> {
    let stdout = child.stdout.take()?.take(limit);
    Some(reader_body(
        ChildStdout {
            _child: child,
            stdout,
        },
        64 * 1024,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use kletka::store::{Registry, VmRecord, VmNetworkConfig, VmState};
    use tower::ServiceExt as _;

    fn test_state(name: &str) -> (SessionState, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kletka-file-{name}-{}", uuid::Uuid::new_v4()));
        let paths = kletka::system::KletkaPaths::with_data_dir(&dir);
        paths.ensure().unwrap();
        (
            SessionState {
                node_secret: "t0k3n".into(),
                node_id: "pod".into(),
                data_dir: dir.clone(),
                uploads: UploadRegistry::default(),
            },
            dir,
        )
    }

    fn put_running_record(data_dir: &Path, vm_id: uuid::Uuid) {
        let paths = kletka::system::KletkaPaths::with_data_dir(data_dir);
        let record = VmRecord {
            id: vm_id,
            name: "file-vm".to_string(),
            image: "default".to_string(),
            state: VmState::Running,
            kernel_path: PathBuf::from("/img/vmlinux"),
            rootfs_path: PathBuf::from("/img/rootfs.ext4"),
            overlay_path: None,
            vsock_cid: None,
            network: Some(VmNetworkConfig { nat: true }),
            fc_pid: None,
            slirp_pid: None,
            ssh_addr: Some("127.42.0.2".to_string()),
            ssh_port: Some(20_002),
            vcpu_count: 1,
            memory_mib: 512,
            disk_mib: 0,
            created_at: kletka_types::time::Timestamp::UNIX_EPOCH,
        };
        Registry::open(&paths).insert(record).unwrap();
        let instance = paths.instance_dir(&vm_id);
        std::fs::create_dir_all(&instance).unwrap();
        std::fs::write(instance.join("ssh_key"), "not-a-real-key").unwrap();
    }

    async fn call(app: Router, request: axum::http::Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    fn start_request(vm: &str) -> axum::http::Request<Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(format!(
                "/internal/file/push/start?vm={vm}&dst=%2Ftmp%2Fapp.conf&size=5"
            ))
            .header("x-node-secret", "t0k3n")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn staged_upload_accumulates_chunks_then_aborts() {
        let (state, dir) = test_state("staged");
        let vm_id = uuid::Uuid::new_v4();
        put_running_record(&dir, vm_id);
        let app = router(state.clone());

        let (status, body) = call(app.clone(), start_request(&vm_id.to_string())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let upload = body["upload"].as_str().unwrap().to_string();

        let chunk = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/internal/file/push/chunk?upload={upload}"))
            .header("x-node-secret", "t0k3n")
            .header("content-length", "5")
            .body(Body::from("hello"))
            .unwrap();
        let (status, body) = call(app, chunk).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["received"], 5);

        let staged = UploadRegistry::uploads_dir(&dir).join(format!("{upload}.part"));
        assert_eq!(std::fs::read(&staged).unwrap(), b"hello");

        assert!(state.uploads.discard(&upload).await);
        assert!(!staged.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn chunk_rejects_unknown_or_malformed_upload_ids() {
        let (state, dir) = test_state("unknown-chunk");
        let app = router(state.clone());
        for uri in [
            "/internal/file/push/chunk?upload=not-a-uuid",
            format!("/internal/file/push/chunk?upload={}", uuid::Uuid::new_v4()).as_str(),
        ] {
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("x-node-secret", "t0k3n")
                .body(Body::from("hello"))
                .unwrap();
            let (status, _) = call(app.clone(), request).await;
            assert_ne!(status, StatusCode::OK, "{uri}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn start_rejects_bad_paths_and_huge_files_without_staging() {
        let (state, dir) = test_state("start-validation");
        let vm_id = uuid::Uuid::new_v4();
        put_running_record(&dir, vm_id);
        let app = router(state.clone());

        let huge = axum::http::Request::builder()
            .method("POST")
            .uri(format!(
                "/internal/file/push/start?vm={vm_id}&dst=%2Ftmp%2Fapp.conf&size={}",
                MAX_FILE_PUSH_BYTES + 1
            ))
            .header("x-node-secret", "t0k3n")
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(app.clone(), huge).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

        let relative = axum::http::Request::builder()
            .method("POST")
            .uri(format!(
                "/internal/file/push/start?vm={vm_id}&dst=relative.conf&size=5"
            ))
            .header("x-node-secret", "t0k3n")
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(app, relative).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let staged = UploadRegistry::uploads_dir(&dir);
        let entries = std::fs::read_dir(&staged)
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(entries, 0, "no staging file may be created for rejected uploads");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pull_body_outlives_the_handler_that_spawned_the_child() {
        let child = tokio::process::Command::new("sh")
            .args(["-c", "sleep 0.2; head -c 5000000 /dev/zero"])
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let body = child_stdout_body(child, 4_000_000).expect("stdout is piped");
        let bytes = to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(
            bytes.len(),
            4_000_000,
            "the body is capped at the stat size"
        );
    }

    #[test]
    fn path_validation() {
        assert!(validate_guest_path("/etc/app.conf").is_ok());
        assert!(validate_guest_path("relative").is_err());
        assert!(validate_guest_path("/a/../b").is_err());
        assert!(validate_guest_path("/x\0y").is_err());
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("/a/b"), "'/a/b'");
        assert_eq!(sh_quote("/a'b"), "'/a'\"'\"'b'");
    }

    #[test]
    fn remote_cmds_match_local_cli() {
        assert_eq!(push_remote_cmd("/x", false), "cat > '/x'");
        assert_eq!(push_remote_cmd("/x", true), "sudo tee '/x' > /dev/null");
        assert_eq!(pull_remote_cmd("/x", false), "cat '/x'");
        assert_eq!(pull_remote_cmd("/x", true), "sudo cat '/x'");
    }

    #[test]
    fn pull_size_cmd_checks_readability_and_quotes() {
        assert_eq!(
            pull_size_cmd("/x", false),
            "test -r '/x' && stat -c %s '/x'"
        );
        assert_eq!(
            pull_size_cmd("/x", true),
            "sudo test -r '/x' && sudo stat -c %s '/x'"
        );
        assert_eq!(
            pull_size_cmd("/x'y", false),
            "test -r '/x'\"'\"'y' && stat -c %s '/x'\"'\"'y'"
        );
    }
}
