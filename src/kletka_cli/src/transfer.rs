use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kletka_types::{MAX_FILE_PULL_BYTES, MAX_FILE_PUSH_BYTES, MAX_UPLOAD_CHUNK_BYTES, Vm};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::archive::{ChannelReader, Tree, unpack};
use crate::client::{Client, transport_error};
use crate::error::{CliError, CliResult, ErrorKind, io_error};
use crate::session::exec_capture;

const PUSH_PREPARE: &str = concat!(
    include_str!("guest/common.sh"),
    include_str!("guest/push_prepare.sh")
);
const PUSH_EXTRACT: &str = concat!(
    include_str!("guest/common.sh"),
    include_str!("guest/push_extract.sh")
);
const PULL_PREPARE: &str = concat!(
    include_str!("guest/common.sh"),
    include_str!("guest/pull_prepare.sh")
);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_WARNINGS: usize = 10;

#[derive(Debug)]
pub struct Copied {
    pub target: String,
    pub folder_files: Option<u64>,
    pub warnings: Vec<String>,
}

impl Copied {
    pub fn noun(&self) -> &'static str {
        match self.folder_files {
            Some(_) => "folder ",
            None => "",
        }
    }

    pub fn summary(&self) -> String {
        match self.folder_files {
            Some(1) => " (1 file)".to_string(),
            Some(files) => format!(" ({files} files)"),
            None => String::new(),
        }
    }

    pub fn warn(&self) {
        for warning in self.warnings.iter().take(MAX_WARNINGS) {
            eprintln!("warning: {warning}");
        }
        if let Some(more @ 1..) = self.warnings.len().checked_sub(MAX_WARNINGS) {
            eprintln!("warning: {more} more warnings not shown");
        }
    }
}

fn skipped(paths: &[String]) -> impl Iterator<Item = String> {
    paths
        .iter()
        .map(|path| format!("skipped '{path}': not a file, folder or symlink"))
}

fn means_contents(raw: &[u8]) -> bool {
    let end = raw.iter().rposition(|byte| *byte != b'/').map_or(0, |last| last + 1);
    let last = raw[..end].rsplit(|byte| *byte == b'/').next().unwrap_or_default();
    matches!(last, b"" | b"." | b"..")
}

fn ends_as_folder(raw: &[u8]) -> bool {
    raw.ends_with(b"/") || raw.ends_with(b"/.")
}

fn contents_need_a_destination(src: &str) -> CliError {
    CliError::new(format!("'{src}' means the contents of a folder; name a destination"))
        .hint("give the folder to copy into as the second path")
}

fn check_guest_path(path: &str) -> CliResult<()> {
    if path.is_empty() {
        return Err(CliError::new("the path in the VM is empty"));
    }
    if path.split('/').any(|part| part == "..") {
        return Err(
            CliError::new(format!("the VM path '{path}' must not contain '..'"))
                .hint("use an absolute path, or one relative to the home folder"),
        );
    }
    Ok(())
}

#[derive(Debug)]
pub struct LocalSource {
    path: PathBuf,
    name: String,
    tree: Option<(Tree, u64)>,
}

impl LocalSource {
    pub fn open(path: &Path, dst: Option<&str>) -> CliResult<Self> {
        if let Some(dst) = dst {
            check_guest_path(dst)?;
        }
        let shown = path.display().to_string();
        let meta = std::fs::metadata(path)
            .map_err(|err| io_error(format!("cannot read '{shown}'"), err))?;
        let too_large =
            || CliError::new(format!("'{shown}' is larger than the 2 GiB transfer limit"));
        let name = if means_contents(path.as_os_str().as_bytes()) {
            if dst.is_none() {
                return Err(contents_need_a_destination(&shown));
            }
            String::new()
        } else {
            path.file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| CliError::new(format!("the name of '{shown}' is not valid UTF-8")))?
                .to_string()
        };
        if !meta.is_dir() {
            if meta.len() > MAX_FILE_PUSH_BYTES as u64 {
                return Err(too_large());
            }
            if name.contains("..") || dst.is_some_and(|dst| dst.contains("..")) {
                return Err(CliError::new(
                    "the VM path of a single file must not contain '..'",
                )
                .hint("rename the file, or push the folder that holds it"));
            }
            return Ok(Self {
                path: path.to_path_buf(),
                name,
                tree: None,
            });
        }
        let tree = Tree::scan(path)?;
        if tree.content_bytes() > MAX_FILE_PUSH_BYTES as u64 {
            return Err(too_large());
        }
        let size = tree.archive_bytes()?;
        if size > MAX_FILE_PUSH_BYTES as u64 {
            return Err(too_large());
        }
        Ok(Self {
            path: path.to_path_buf(),
            name,
            tree: Some((tree, size)),
        })
    }
}

pub fn check_pull(src: &str, dst: Option<&Path>) -> CliResult<()> {
    check_guest_path(src)?;
    if dst.is_none() && means_contents(src.as_bytes()) {
        return Err(contents_need_a_destination(src));
    }
    Ok(())
}

pub async fn push(
    client: &Client,
    vm: &Vm,
    source: LocalSource,
    dst: Option<&str>,
    sudo: bool,
) -> CliResult<Copied> {
    let guest = Guest::new(client, vm, sudo);
    let dst = dst.unwrap_or("~");
    let Some((tree, size)) = source.tree else {
        let args = [dst, &source.name, "file", &guest.stage];
        let target = guest.run(PUSH_PREPARE, &args).await?.value;
        client.file_push(vm, &source.path, &target, sudo).await?;
        return Ok(Copied {
            target,
            folder_files: None,
            warnings: Vec::new(),
        });
    };
    let warnings = skipped(&tree.skipped).collect();
    let folder_files = Some(tree.files);
    let mode = format!("{:o}", tree.mode);
    let work = async {
        let args = [dst, &source.name, "dir", &guest.stage];
        let target = guest.run(PUSH_PREPARE, &args).await?.value;
        let (tx, mut rx) = mpsc::channel(2);
        let mut packer = Some(tokio::task::spawn_blocking(move || {
            tree.send(MAX_UPLOAD_CHUNK_BYTES, tx)
        }));
        client
            .upload(vm, &guest.archive(), size, sudo, async || {
                let chunk = rx.recv().await;
                if chunk.is_none()
                    && let Some(packer) = packer.take()
                {
                    packer.await.map_err(worker_error)??;
                }
                Ok(chunk)
            })
            .await?;
        guest
            .run(PUSH_EXTRACT, &[&target, &mode, &guest.stage])
            .await?;
        Ok(target)
    };
    match interruptible(work).await {
        Ok(target) => Ok(Copied {
            target,
            folder_files,
            warnings,
        }),
        Err(err) => {
            if let Some(warning) = guest.clean_up().await {
                eprintln!("warning: {warning}");
            }
            Err(err)
        }
    }
}

pub async fn pull(
    client: &Client,
    vm: &Vm,
    src: &str,
    dst: Option<&Path>,
    sudo: bool,
) -> CliResult<Copied> {
    let guest = Guest::new(client, vm, sudo);
    let limit = MAX_FILE_PULL_BYTES.to_string();
    let result = interruptible(async {
        let reply = guest
            .run(PULL_PREPARE, &[src, &guest.stage, &limit])
            .await?;
        let source = GuestSource::parse(&reply.value)?;
        let name = Path::new(&source.path)
            .file_name()
            .filter(|_| !means_contents(src.as_bytes()));
        let target = local_target(dst.unwrap_or(Path::new(".")), name, source.dir.is_some())?;
        let Some((mode, size)) = source.dir else {
            return Ok((source.path, target, None));
        };

        let archive = guest.archive();
        let mut response = client.download(vm, &archive, sudo).await?;
        let (tx, rx) = mpsc::channel(16);
        let unpacker = {
            let target = target.clone();
            tokio::task::spawn_blocking(move || {
                unpack(ChannelReader::new(rx), size, &target, mode)
            })
        };
        let received = loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(chunk).await.is_err() {
                        break Ok(());
                    }
                }
                Ok(None) => break Ok(()),
                Err(err) => break Err(transport_error(client.url(), &err)),
            }
        };
        drop(tx);
        let unpacked = unpacker.await.map_err(worker_error)?;
        received?;
        let unpacked = unpacked?;
        let mut warnings = reply.warnings;
        warnings.extend(skipped(&unpacked.skipped));
        Ok((source.path, target, Some((unpacked.files, warnings))))
    })
    .await;

    if let Ok((path, target, None)) = &result {
        interruptible(client.file_pull(vm, path, target, sudo)).await?;
        return Ok(Copied {
            target: target.display().to_string(),
            folder_files: None,
            warnings: Vec::new(),
        });
    }
    let leftover = guest.clean_up().await;
    match result {
        Ok((_, target, folder)) => {
            let (files, mut warnings) = folder.unwrap_or_default();
            warnings.extend(leftover);
            Ok(Copied {
                target: target.display().to_string(),
                folder_files: Some(files),
                warnings,
            })
        }
        Err(err) => {
            if let Some(warning) = leftover {
                eprintln!("warning: {warning}");
            }
            Err(err)
        }
    }
}

fn local_target(dst: &Path, name: Option<&std::ffi::OsStr>, dir: bool) -> CliResult<PathBuf> {
    let into = dst.is_dir() || ends_as_folder(dst.as_os_str().as_bytes());
    let exists = |path: &Path| path.symlink_metadata().is_ok();
    let base: PathBuf = dst.components().collect();
    let target = match name.filter(|_| into) {
        Some(name) => {
            if exists(&base) && !base.is_dir() {
                return Err(CliError::new(format!("'{}' is not a folder", base.display())));
            }
            base.join(name)
        }
        None => base,
    };
    if dir && exists(&target) && !target.is_dir() {
        return Err(CliError::new(format!(
            "'{}' exists and is not a folder",
            target.display()
        )));
    }
    if !dir && target.is_dir() {
        return Err(CliError::new(format!("'{}' is a folder", target.display())));
    }
    Ok(target)
}

fn worker_error(err: tokio::task::JoinError) -> CliError {
    CliError::new("the copy stopped unexpectedly").detail(err)
}

async fn interruptible<T>(work: impl Future<Output = CliResult<T>>) -> CliResult<T> {
    use tokio::signal::unix::{SignalKind, signal};

    let watch_err = |err| CliError::new("cannot watch for signals").detail(err);
    let mut terminate = signal(SignalKind::terminate()).map_err(watch_err)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(watch_err)?;
    tokio::select! {
        result = work => result,
        _ = terminate.recv() => Err(CliError::new("interrupted")),
        _ = interrupt.recv() => Err(CliError::new("interrupted")),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct GuestSource {
    path: String,
    dir: Option<(u32, u64)>,
}

impl GuestSource {
    fn parse(value: &str) -> CliResult<Self> {
        let mut fields = value.splitn(4, '|');
        let mut next = || fields.next().unwrap_or_default();
        let (kind, mode, size, path) = (next(), next(), next(), next());
        let dir = match kind {
            "file" => Some(None),
            "dir" => u32::from_str_radix(mode, 8)
                .ok()
                .zip(size.parse().ok())
                .map(Some),
            _ => None,
        };
        match dir {
            Some(dir) if !path.is_empty() => Ok(Self {
                path: path.to_string(),
                dir,
            }),
            _ => Err(CliError::new("the VM sent an unexpected response").detail(value)),
        }
    }
}

#[derive(Debug)]
struct Reply {
    value: String,
    warnings: Vec<String>,
}

struct Guest<'a> {
    client: &'a Client,
    vm: &'a Vm,
    sudo: bool,
    stage: String,
}

fn sh_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

fn script_command(script: &str, tag: &str, args: &[&str], sudo: bool) -> String {
    let mut command = format!(
        "{}sh -c {} kletka {tag} \"$HOME\"",
        if sudo { "sudo " } else { "" },
        sh_quote(script)
    );
    for arg in args {
        command.push(' ');
        command.push_str(&sh_quote(arg));
    }
    command
}

fn parse_reply(output: &[u8], tag: &str, sudo: bool) -> CliResult<Reply> {
    let output = String::from_utf8_lossy(output);
    let (open, close) = (format!("{tag}|"), format!("|{tag}"));
    let parsed = output.split_once(&open).and_then(|(before, rest)| {
        let (value, _) = rest.rsplit_once(&close)?;
        let (status, value) = value.split_once('|')?;
        Some((before, status, value))
    });
    let Some((before, status, value)) = parsed else {
        return Err(CliError::new("the VM could not run the copy commands")
            .hint("check that `kletka exec` works on this VM")
            .detail(output.trim()));
    };
    let warnings: Vec<String> = before
        .lines()
        .filter(|line| line.starts_with("tar: "))
        .map(|line| line.escape_debug().to_string())
        .collect();
    let cause = before.lines().find(|line| !line.trim().is_empty());
    let err = match (status, cause) {
        ("ok" | "file" | "dir", _) => {
            let value = match status {
                "ok" => value.to_string(),
                _ => format!("{status}|{value}"),
            };
            return Ok(Reply { value, warnings });
        }
        ("command", Some(cause)) => {
            CliError::new(format!("{value}: {}", cause.trim().escape_debug()))
        }
        _ => CliError::new(value),
    };
    let denied = status == "denied" || before.contains("Permission denied");
    let err = match status {
        "missing" => err.kind(ErrorKind::NotFound),
        "notar" => err.hint("install `tar` in the VM to copy folders"),
        _ => err,
    };
    let err = match (denied || status == "missing") && !sudo {
        true => err.hint("pass `--sudo` if only root can access it"),
        false => err,
    };
    Err(match before.trim() {
        "" => err,
        before => err.detail(before),
    })
}

impl<'a> Guest<'a> {
    fn new(client: &'a Client, vm: &'a Vm, sudo: bool) -> Self {
        Self {
            client,
            vm,
            sudo,
            stage: format!("/var/tmp/.kletka-{}", Uuid::new_v4().simple()),
        }
    }

    fn archive(&self) -> String {
        format!("{}/archive", self.stage)
    }

    async fn run(&self, script: &str, args: &[&str]) -> CliResult<Reply> {
        let tag = Uuid::new_v4().simple().to_string();
        let command = script_command(script, &tag, args, self.sudo);
        let (_, output) = exec_capture(self.client, &self.vm.id, command).await?;
        parse_reply(&output, &tag, self.sudo)
    }

    async fn clean_up(&self) -> Option<String> {
        let command = format!(
            "{}rm -rf {}",
            if self.sudo { "sudo " } else { "" },
            self.stage
        );
        let removal = exec_capture(self.client, &self.vm.id, command);
        match tokio::time::timeout(CLEANUP_TIMEOUT, removal).await {
            Ok(Ok((0, _))) => None,
            _ => Some(format!(
                "could not remove the temporary folder {}:{}",
                self.vm.name, self.stage
            )),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::sync::{Arc, Mutex};

    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            let path = std::env::temp_dir().join(format!("kletka-copy-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct Recorded {
        stages: Vec<PathBuf>,
        sudo_runs: usize,
        break_uploads: bool,
        truncate_downloads: bool,
    }

    struct Fixture {
        temp: TempDir,
        client: Client,
        vm: Vm,
        recorded: Arc<Mutex<Recorded>>,
    }

    impl Fixture {
        async fn new() -> Self {
            let temp = TempDir::new();
            let home = temp.path().join("home");
            let bin = temp.path().join("bin");
            fs::create_dir(&home).unwrap();
            fs::create_dir(&bin).unwrap();
            fs::create_dir(temp.path().join("local")).unwrap();
            fs::write(
                bin.join("sudo"),
                "#!/bin/sh\necho x >>\"${0%/*}/sudo.log\"\nHOME=/nowhere exec \"$@\"\n",
            )
            .unwrap();
            mode(&bin.join("sudo"), 0o755);
            let recorded = Arc::new(Mutex::new(Recorded::default()));
            let url = fake_control(home, bin, recorded.clone()).await;
            let vm = serde_json::from_value(serde_json::json!({
                "id": Uuid::new_v4(), "name": "vm", "image": "default", "vcpu": 1,
                "memory_mib": 512, "disk_mib": 0, "nat": true, "status": "running",
                "assigned_node": null, "idle_timeout_secs": 0, "idle_timeout_default": true,
            }))
            .unwrap();
            Self {
                client: Client::new(url, "tok"),
                temp,
                vm,
                recorded,
            }
        }

        fn home(&self, path: &str) -> PathBuf {
            self.temp.path().join("home").join(path)
        }

        fn local(&self, path: &str) -> PathBuf {
            self.temp.path().join("local").join(path)
        }

        async fn push(&self, src: &str, dst: Option<&str>, sudo: bool) -> CliResult<Copied> {
            let mut path = self.local("").into_os_string();
            path.push(src);
            let source = LocalSource::open(Path::new(&path), dst)?;
            push(&self.client, &self.vm, source, dst, sudo).await
        }

        async fn pull(&self, src: &str, dst: &str, sudo: bool) -> CliResult<Copied> {
            let mut path = self.local("").into_os_string();
            path.push(dst);
            pull(&self.client, &self.vm, src, Some(Path::new(&path)), sudo).await
        }

        fn assert_no_stages(&self) {
            let recorded = self.recorded.lock().unwrap();
            assert!(!recorded.stages.is_empty());
            for stage in &recorded.stages {
                assert!(stage.starts_with("/var/tmp"), "{}", stage.display());
                assert!(!stage.exists(), "{} was left behind", stage.display());
            }
        }
    }

    fn guest_command(home: &Path, bin: &Path, command: &str) -> tokio::process::Command {
        let mut shell = tokio::process::Command::new("bash");
        let path = std::env::var("PATH").unwrap();
        shell
            .args(["-c", command])
            .env("HOME", home)
            .env("PATH", format!("{}:{path}", bin.display()));
        shell
    }

    async fn fake_control(home: PathBuf, bin: PathBuf, recorded: Arc<Mutex<Recorded>>) -> String {
        use axum::extract::ws::{Message, WebSocketUpgrade};
        use axum::extract::{Query, State};
        use axum::http::StatusCode;
        use axum::routing::{get, post};

        type Params = Query<HashMap<String, String>>;
        type Uploads = HashMap<String, (String, u64, Vec<u8>)>;
        #[derive(Clone)]
        struct Control {
            home: PathBuf,
            bin: PathBuf,
            recorded: Arc<Mutex<Recorded>>,
            uploads: Arc<Mutex<Uploads>>,
        }

        async fn exec(State(control): State<Control>, ws: WebSocketUpgrade) -> axum::response::Response {
            ws.on_upgrade(async move |mut socket| {
                let Some(Ok(Message::Text(header))) = socket.recv().await else {
                    panic!("header expected");
                };
                let header: serde_json::Value = serde_json::from_str(&header).unwrap();
                let command = header["cmd"][0].as_str().unwrap();
                if command.starts_with("sudo ") {
                    control.recorded.lock().unwrap().sudo_runs += 1;
                }
                let output = guest_command(&control.home, &control.bin, command)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .await
                    .unwrap();
                for data in [output.stdout, output.stderr] {
                    socket.send(Message::Binary(data.into())).await.unwrap();
                }
                let exit = format!(r#"{{"exit":{}}}"#, output.status.code().unwrap());
                socket.send(Message::Text(exit.into())).await.unwrap();
            })
        }

        async fn start(State(control): State<Control>, Query(query): Params) -> axum::Json<serde_json::Value> {
            let (dst, size) = (query["dst"].clone(), query["size"].parse().unwrap());
            assert!(dst.starts_with('/') && !dst.contains(".."), "{dst}");
            if let Some(stage) = dst.strip_suffix("/archive") {
                control.recorded.lock().unwrap().stages.push(stage.into());
            }
            let id = Uuid::new_v4().to_string();
            control
                .uploads
                .lock()
                .unwrap()
                .insert(id.clone(), (dst, size, Vec::new()));
            axum::Json(serde_json::json!({ "upload": id }))
        }

        async fn chunk(
            State(control): State<Control>,
            Query(query): Params,
            body: axum::body::Bytes,
        ) -> StatusCode {
            if control.recorded.lock().unwrap().break_uploads {
                return StatusCode::BAD_GATEWAY;
            }
            let mut uploads = control.uploads.lock().unwrap();
            uploads.get_mut(&query["upload"]).unwrap().2.extend(&body);
            StatusCode::OK
        }

        async fn finish(State(control): State<Control>, Query(query): Params) -> StatusCode {
            let (dst, size, data) = control.uploads.lock().unwrap().remove(&query["upload"]).unwrap();
            assert_eq!(size, data.len() as u64);
            match fs::write(dst, data) {
                Ok(()) => StatusCode::OK,
                Err(_) => StatusCode::BAD_GATEWAY,
            }
        }

        async fn download(State(control): State<Control>, Query(query): Params) -> Vec<u8> {
            let src = PathBuf::from(&query["src"]);
            let mut data = fs::read(&src).unwrap();
            let mut recorded = control.recorded.lock().unwrap();
            if src.ends_with("archive") {
                recorded.stages.push(src.parent().unwrap().into());
            }
            if recorded.truncate_downloads {
                data.truncate(data.len() / 2);
            }
            data
        }

        let app = axum::Router::new()
            .route("/v1/vms/{id}/exec", get(exec))
            .route("/v1/vms/{id}/file/push/start", post(start))
            .route("/v1/vms/{id}/file/push/chunk", post(chunk))
            .layer(axum::extract::DefaultBodyLimit::disable())
            .route("/v1/vms/{id}/file/push/finish", post(finish))
            .route("/v1/vms/{id}/file/push/abort", post(async || StatusCode::OK))
            .route("/v1/vms/{id}/file/pull", get(download))
            .with_state(Control {
                home,
                bin,
                recorded,
                uploads: Arc::default(),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write(path: PathBuf, data: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    const ODD_NAME: &str = "-it's a \"$(name)\"\nwith | lines";

    fn sample_tree(root: &Path) {
        write(root.join("run.sh"), "#!/bin/sh");
        mode(&root.join("run.sh"), 0o755);
        write(root.join("deep/er/private"), "secret");
        mode(&root.join("deep/er/private"), 0o600);
        write(root.join(ODD_NAME), "odd");
        write(root.join("n".repeat(200)).join("m".repeat(200)), "long");
        fs::write(root.join("big"), vec![7; 9 * 1024 * 1024]).unwrap();
        fs::create_dir(root.join("empty")).unwrap();
        symlink("deep/er", root.join("link")).unwrap();
        symlink("/does/not/exist", root.join("dangling")).unwrap();
        fs::hard_link(root.join("run.sh"), root.join("run-too.sh")).unwrap();
        fs::create_dir(root.join("locked")).unwrap();
        write(root.join("locked/file"), "x");
        mode(&root.join("locked"), 0o555);
        mode(root, 0o750);
    }

    fn describe(root: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(path) = pending.pop() {
            let meta = path.symlink_metadata().unwrap();
            let name = path.strip_prefix(root).unwrap().display().to_string();
            let mode = meta.permissions().mode() & 0o7777;
            if meta.is_symlink() {
                found.push(format!("{name} -> {}", fs::read_link(&path).unwrap().display()));
            } else if meta.is_dir() {
                found.push(format!("{name}/ {mode:o}"));
                pending.extend(fs::read_dir(&path).unwrap().map(|entry| entry.unwrap().path()));
            } else {
                let data = fs::read(&path).unwrap();
                let sum = data.iter().map(|byte| u64::from(*byte)).sum::<u64>();
                found.push(format!("{name} {mode:o} {} {sum}", data.len()));
            }
        }
        found.sort();
        found
    }

    fn unlock(path: &Path) {
        mode(&path.join("locked"), 0o755);
    }

    #[tokio::test]
    async fn folders_survive_a_round_trip() {
        let fixture = Fixture::new().await;
        let source = fixture.local("app");
        sample_tree(&source);

        let pushed = fixture.push("app", None, false).await.unwrap();
        assert_eq!(pushed.target, fixture.home("app").display().to_string());
        assert_eq!(pushed.folder_files, Some(9));
        assert_eq!(describe(&fixture.home("app")), describe(&source));

        let pulled = fixture.pull("app", "back/", false).await.unwrap();
        assert_eq!(pulled.target, fixture.local("back/app").display().to_string());
        assert_eq!(pulled.folder_files, Some(9));
        assert!(pulled.warnings.is_empty(), "{:?}", pulled.warnings);
        assert_eq!(describe(&fixture.local("back/app")), describe(&source));

        fixture.assert_no_stages();
        for path in [source, fixture.home("app"), fixture.local("back/app")] {
            unlock(&path);
        }
    }

    #[tokio::test]
    async fn destinations_follow_the_same_rules_both_ways() {
        let fixture = Fixture::new().await;
        for root in [fixture.local(""), fixture.home("")] {
            write(root.join("src/f"), "f");
            write(root.join("file"), "file");
        }
        let cases = [
            ("src", "new", "new/f"),
            ("src", "new", "new/src/f"),
            ("src", "slash/", "slash/src/f"),
            ("src/", "a/b/named", "a/b/named/f"),
            ("src/.", "new2", "new2/f"),
            ("src/.", "new2", "new2/f"),
            ("src/.", "new3/", "new3/f"),
            ("file", "copy", "copy"),
            ("file", "new", "new/file"),
            ("file", "dir/", "dir/file"),
            ("file", "x/y/z", "x/y/z"),
            (ODD_NAME, "odd/", "odd/-it's a \"$(name)\"\nwith | lines"),
            ("file", "it's -odd", "it's -odd"),
        ];
        for root in [fixture.local(""), fixture.home("")] {
            write(root.join(ODD_NAME), "odd");
        }
        for (src, dst, landed) in cases {
            fixture.push(src, Some(dst), false).await.unwrap();
            assert!(fixture.home(landed).is_file(), "push {src} {dst}");
            fixture.pull(src, dst, false).await.unwrap();
            assert!(fixture.local(landed).is_file(), "pull {src} {dst}");
        }
        assert!(!fixture.home("new2/src").exists() && !fixture.local("new2/src").exists());

        for (src, dst, message) in [
            ("src", "file", "exists and is not a"),
            ("src", "file/", "is not a"),
            ("file", "clash", "is a "),
        ] {
            fs::create_dir_all(fixture.home("clash/file")).unwrap();
            fs::create_dir_all(fixture.local("clash/file")).unwrap();
            let err = fixture.push(src, Some(dst), false).await.unwrap_err();
            assert!(err.message.contains(message), "push: {}", err.message);
            let err = fixture.pull(src, dst, false).await.unwrap_err();
            assert!(err.message.contains(message), "pull: {}", err.message);
        }
        fixture.assert_no_stages();
    }

    #[tokio::test]
    async fn merging_replaces_same_names_and_keeps_the_rest() {
        let fixture = Fixture::new().await;
        for (from, to) in [
            (fixture.local("src"), fixture.home("dst")),
            (fixture.home("src"), fixture.local("dst")),
        ] {
            write(from.join("sub/same"), "new");
            write(from.join("added"), "added");
            mode(&from, 0o777);
            mode(&from.join("sub"), 0o777);
            write(to.join("sub/same"), "old");
            write(to.join("sub/other"), "other");
            mode(&to, 0o700);
            mode(&to.join("sub"), 0o700);
        }
        fixture.push("src/.", Some("dst"), false).await.unwrap();
        fixture.pull("src/.", "dst", false).await.unwrap();
        for root in [fixture.home("dst"), fixture.local("dst")] {
            assert_eq!(fs::read(root.join("sub/same")).unwrap(), b"new");
            assert_eq!(fs::read(root.join("sub/other")).unwrap(), b"other");
            assert_eq!(fs::read(root.join("added")).unwrap(), b"added");
            for dir in [root.clone(), root.join("sub")] {
                let kept = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(kept, 0o700, "{} keeps its mode", dir.display());
            }
        }
    }

    #[tokio::test]
    async fn sudo_applies_to_every_guest_command() {
        let fixture = Fixture::new().await;
        write(fixture.local("app/f"), "f");
        fixture.push("app", None, true).await.unwrap();
        assert!(fixture.home("app/f").is_file(), "~ stays the login user's home");
        fixture.pull("~/app", "back", true).await.unwrap();
        assert!(fixture.local("back/f").is_file());
        assert_eq!(fixture.recorded.lock().unwrap().sudo_runs, 4);
        fixture.assert_no_stages();
    }

    #[tokio::test]
    async fn failed_copies_report_errors_and_clean_up() {
        let fixture = Fixture::new().await;
        write(fixture.local("app/f"), "f");
        write(fixture.home("app2/f"), "f");
        fixture.recorded.lock().unwrap().break_uploads = true;
        assert!(fixture.push("app", None, false).await.is_err());
        assert!(!fixture.home("app").exists());

        fixture.recorded.lock().unwrap().truncate_downloads = true;
        let err = fixture.pull("app2", "back", false).await.unwrap_err();
        assert!(err.message.contains("incomplete"), "{}", err.message);
        let names: Vec<_> = fs::read_dir(fixture.local(""))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["app"], "no partial folder is left");
        fixture.assert_no_stages();

        let err = fixture.pull("missing", "back", false).await.unwrap_err();
        assert!(err.is_not_found(), "{}", err.message);
        assert!(err.hint.unwrap().contains("--sudo"));
    }

    #[tokio::test]
    async fn a_failed_unpack_removes_the_new_folder() {
        let fixture = Fixture::new().await;
        let stage = fixture.temp.path().join("stage");
        let target = fixture.home("new");
        write(stage.join("archive"), &"not a tar archive".repeat(100));
        let args = [target.to_str().unwrap(), "755", stage.to_str().unwrap()];
        let command = script_command(PUSH_EXTRACT, "tag", &args, false);
        let output = guest_command(&fixture.home(""), fixture.temp.path(), &command)
            .output()
            .await
            .unwrap();
        let err = parse_reply(&output.stdout, "tag", false).unwrap_err();
        assert!(err.message.contains("cannot unpack into"), "{}", err.message);
        assert!(!output.status.success() && !stage.exists() && !target.exists());
    }

    #[test]
    fn sources_that_mean_contents_need_a_destination() {
        for raw in [".", "./", "..", "a/.", "a/..", "/", "a/./"] {
            assert!(means_contents(raw.as_bytes()), "{raw}");
        }
        for raw in ["a", "a/", "./a", "~", ".git", "a.."] {
            assert!(!means_contents(raw.as_bytes()), "{raw}");
        }
        assert!(LocalSource::open(Path::new("."), None).is_err());
        assert!(check_pull("/srv/.", None).is_err());
        assert!(check_pull("/srv/.", Some(Path::new("x"))).is_ok());
        assert!(check_pull("/srv/../etc", None).is_err());
        assert!(check_pull("", None).is_err());
    }

    #[test]
    fn missing_sources_fail_before_the_vm_is_contacted() {
        let err = LocalSource::open(Path::new("/no/such/file"), None).unwrap_err();
        assert!(err.message.contains("no such file"), "{}", err.message);
    }
}
