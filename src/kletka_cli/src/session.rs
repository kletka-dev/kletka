use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt as _, StreamExt as _};
use kletka_types::{SessionHeader, SessionKind};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{self, Message, client::IntoClientRequest as _};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

use crate::client::{Client, status_error};
use crate::error::{CliError, CliResult, ErrorKind, error_chain};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsWrite = SplitSink<Ws, Message>;
type WsRead = SplitStream<Ws>;

const DETACH_BYTE: u8 = 0x1d;

fn ws_url(control_url: &str, vm_id: &Uuid, op: &str) -> String {
    let base = control_url.trim_end_matches('/');
    let base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base.to_string()
    };
    format!("{base}/v1/vms/{vm_id}/{op}")
}

fn header(kind: SessionKind) -> SessionHeader {
    SessionHeader {
        session_id: None,
        kind,
        pty_cols: None,
        pty_rows: None,
        term: None,
        colorterm: None,
    }
}

async fn open(
    client: &Client,
    vm_id: &Uuid,
    header: &SessionHeader,
) -> CliResult<(WsWrite, WsRead)> {
    let op = match &header.kind {
        SessionKind::Exec { .. } => "exec",
        SessionKind::Console { .. } => "console",
        SessionKind::Proxy { .. } => "proxy",
        SessionKind::FilePush { .. } | SessionKind::FilePull { .. } => {
            unreachable!("file transfers use HTTP")
        }
    };
    let mut request = ws_url(client.url(), vm_id, op)
        .into_client_request()
        .map_err(|err| {
            CliError::new(format!(
                "'{}' is not a valid control-plane URL",
                client.url()
            ))
            .detail(err)
        })?;
    let auth = format!("Bearer {}", client.token()).parse().map_err(|_| {
        CliError::new("the stored token is malformed").hint("run `kletka login` again")
    })?;
    request.headers_mut().insert("authorization", auth);
    request.headers_mut().insert(
        kletka_types::SCOPE_HEADER,
        tokio_tungstenite::tungstenite::http::HeaderValue::from_static(kletka_types::USER_SCOPE),
    );
    if let Some(namespace) = client.namespace() {
        let value = namespace
            .parse()
            .map_err(|_| CliError::new(format!("'{namespace}' is not a valid namespace name")))?;
        request
            .headers_mut()
            .insert(kletka_types::NAMESPACE_HEADER, value);
    }

    let (ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|err| connect_error(client.url(), op, err))?;
    let (mut write, read) = ws.split();
    let text = serde_json::to_string(header).expect("session header serializes");
    write
        .send(Message::Text(text.into()))
        .await
        .map_err(|err| CliError::new("the session closed before it started").detail(err))?;
    Ok((write, read))
}

fn connect_error(url: &str, op: &str, err: tungstenite::Error) -> CliError {
    match err {
        tungstenite::Error::Http(response) => status_error(
            response.status(),
            response.body().as_deref().unwrap_or_default(),
            &format!("open a {op} session"),
        ),
        other => CliError::new(format!("cannot reach the control plane at {url}"))
            .hint("check the URL and your network connection")
            .detail(error_chain(&other)),
    }
}

fn exit_code(text: &str) -> Option<i32> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    value.get("exit")?.as_i64().map(|code| code as i32)
}

fn write_stdout(data: &[u8]) -> CliResult<()> {
    let mut stdout = std::io::stdout();
    stdout
        .write_all(data)
        .and_then(|()| stdout.flush())
        .map_err(|err| CliError::new("cannot write to stdout").detail(err))
}

fn lost(err: impl std::fmt::Display) -> CliError {
    CliError::new("lost the connection to the session").detail(err)
}

pub fn stdin_reader(chunk: usize) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut stdin = std::io::stdin();
        let mut buf = vec![0u8; chunk];
        while let Ok(n @ 1..) = stdin.read(&mut buf) {
            if tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    rx
}

pub async fn exec(
    client: &Client,
    vm_id: &Uuid,
    cmd: &[String],
    mut stdin: mpsc::Receiver<Vec<u8>>,
) -> CliResult<i32> {
    let kind = SessionKind::Exec {
        cmd: cmd.to_vec(),
        pty: false,
    };
    let (mut write, mut read) = open(client, vm_id, &header(kind)).await?;

    let mut stdin_open = true;
    loop {
        tokio::select! {
            chunk = stdin.recv(), if stdin_open => match chunk {
                Some(bytes) if bytes.is_empty() => {}
                Some(bytes) => write.send(Message::Binary(bytes.into())).await.map_err(lost)?,
                None => {
                    stdin_open = false;
                    write.send(Message::Binary(Vec::new().into())).await.map_err(lost)?;
                }
            },
            msg = read.next() => match msg {
                Some(Ok(Message::Binary(data))) => write_stdout(&data)?,
                Some(Ok(Message::Text(text))) => {
                    if let Some(code) = exit_code(&text) {
                        return Ok(code);
                    }
                }
                Some(Ok(Message::Close(frame))) => return Err(ended_early(frame)),
                Some(Ok(_)) => {}
                Some(Err(err)) => return Err(lost(err)),
                None => return Err(ended_early(None)),
            },
        }
    }
}

const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(20);
const CAPTURE_TAIL_BYTES: usize = 64 * 1024;

pub(crate) async fn exec_capture(
    client: &Client,
    vm_id: &Uuid,
    cmd: String,
) -> CliResult<(i32, Vec<u8>)> {
    let kind = SessionKind::Exec {
        cmd: vec![cmd],
        pty: false,
    };
    let (mut write, mut read) = open(client, vm_id, &header(kind)).await?;
    let mut keepalive =
        tokio::time::interval_at(tokio::time::Instant::now() + KEEPALIVE, KEEPALIVE);
    let mut output = Vec::new();
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                write.send(Message::Ping(Vec::new().into())).await.map_err(lost)?;
            }
            msg = read.next() => match msg {
                Some(Ok(Message::Binary(data))) => {
                    output.extend_from_slice(&data);
                    if output.len() > 2 * CAPTURE_TAIL_BYTES {
                        output.drain(..output.len() - CAPTURE_TAIL_BYTES);
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    if let Some(code) = exit_code(&text) {
                        return Ok((code, output));
                    }
                }
                Some(Ok(Message::Close(frame))) => return Err(ended_early(frame)),
                Some(Ok(_)) => {}
                Some(Err(err)) => return Err(lost(err)),
                None => return Err(ended_early(None)),
            },
        }
    }
}

fn ended_early(frame: Option<tungstenite::protocol::CloseFrame>) -> CliError {
    let reason = frame
        .map(|frame| frame.reason.to_string())
        .unwrap_or_default();
    let err = CliError::new("the session ended before the command finished");
    if reason.is_empty() {
        err
    } else {
        err.detail(reason)
    }
}

pub async fn exec_pty(client: &Client, vm_id: &Uuid, cmd: &[String]) -> CliResult<i32> {
    let kind = SessionKind::Exec {
        cmd: cmd.to_vec(),
        pty: true,
    };
    interactive(client, vm_id, kind, stdin_reader(64))
        .await?
        .ok_or_else(|| ended_early(None))
}

pub async fn console(client: &Client, vm_name: &str, vm_id: &Uuid, serial: bool) -> CliResult<()> {
    let kind = SessionKind::Console { serial };
    match interactive(client, vm_id, kind, stdin_reader(64)).await? {
        None | Some(0) => Ok(()),
        Some(code) => Err(CliError::new("could not open a shell in the VM")
            .hint(format!(
                "the guest may still be booting; retry, or use `kletka console --serial -n {vm_name}`"
            ))
            .detail(format!("guest ssh exited with status {code}"))),
    }
}

async fn interactive(
    client: &Client,
    vm_id: &Uuid,
    kind: SessionKind,
    mut stdin: mpsc::Receiver<Vec<u8>>,
) -> CliResult<Option<i32>> {
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use tokio::signal::unix::{SignalKind, signal};

    let (cols, rows) = crossterm::terminal::size()
        .map(|(c, r)| (Some(c), Some(r)))
        .unwrap_or((None, None));
    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let header = SessionHeader {
        pty_cols: cols,
        pty_rows: rows,
        term: env("TERM"),
        colorterm: env("COLORTERM"),
        ..header(kind)
    };
    let (mut write, mut read) = open(client, vm_id, &header).await?;
    let mut resized = signal(SignalKind::window_change())
        .map_err(|err| CliError::new("cannot watch for terminal resizes").detail(err))?;

    struct RawMode;
    impl Drop for RawMode {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }
    let raw_mode = enable_raw_mode().is_ok().then_some(RawMode);

    let mut exit = None;
    let mut close_reason = None;
    loop {
        tokio::select! {
            biased;
            input = stdin.recv() => match input {
                Some(bytes) if bytes.contains(&DETACH_BYTE) => break,
                Some(bytes) => write.send(Message::Binary(bytes.into())).await.map_err(lost)?,
                None => break,
            },
            _ = resized.recv() => {
                if let Ok((cols, rows)) = crossterm::terminal::size() {
                    let resize = format!(r#"{{"pty_cols":{cols},"pty_rows":{rows}}}"#);
                    let _ = write.send(Message::Text(resize.into())).await;
                }
            }
            msg = read.next() => match msg {
                Some(Ok(Message::Binary(data))) => write_stdout(&data)?,
                Some(Ok(Message::Text(text))) => {
                    if let Some(code) = exit_code(&text) {
                        exit = Some(code);
                        break;
                    }
                }
                Some(Ok(Message::Close(frame))) => {
                    close_reason = frame.map(|f| f.reason.to_string()).filter(|r| !r.is_empty());
                    break;
                }
                Some(Ok(_)) => {}
                Some(Err(_)) | None => break,
            },
        }
    }
    drop(raw_mode);
    if let Some(reason) = close_reason.filter(|_| exit.is_none()) {
        eprintln!("\nsession closed by the control plane: {reason}");
    }
    Ok(exit)
}

const PROXY_HOLD: Duration = Duration::from_secs(30);
const PROXY_RETRY_MIN: Duration = Duration::from_millis(250);
const PROXY_RETRY_MAX: Duration = Duration::from_secs(2);
const PROXY_PROBE_EVERY: Duration = Duration::from_secs(15);
const PROXY_WARN_EVERY: Duration = Duration::from_secs(30);

#[derive(Default)]
struct WarnThrottle(std::sync::Mutex<Option<Instant>>);

impl WarnThrottle {
    fn ready(&self) -> bool {
        let mut last = self.0.lock().expect("warn throttle lock");
        if last.is_some_and(|last| last.elapsed() < PROXY_WARN_EVERY) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }
}

pub struct ProxyGate {
    hold: Duration,
    retry: tokio::sync::Mutex<()>,
    held: WarnThrottle,
    dropped: WarnThrottle,
}

impl Default for ProxyGate {
    fn default() -> Self {
        Self::new(PROXY_HOLD)
    }
}

impl ProxyGate {
    fn new(hold: Duration) -> Self {
        Self {
            hold,
            retry: tokio::sync::Mutex::new(()),
            held: WarnThrottle::default(),
            dropped: WarnThrottle::default(),
        }
    }

    async fn open(
        &self,
        client: &Client,
        vm_id: &Uuid,
        remote_port: u16,
        stream: &TcpStream,
    ) -> CliResult<Option<(WsWrite, WsRead)>> {
        let header = header(SessionKind::Proxy {
            tcp_port: remote_port,
        });
        let mut refusal = match open(client, vm_id, &header).await {
            Err(err) if err.kind == ErrorKind::TooManyRequests => err,
            result => return result.map(Some),
        };
        if self.held.ready() {
            tracing::warn!(
                "port {remote_port}: {refusal}; holding new connections for up to {}s",
                self.hold.as_secs()
            );
        }
        let retry = async {
            let _turn = self.retry.lock().await;
            let mut backoff = PROXY_RETRY_MIN;
            loop {
                match open(client, vm_id, &header).await {
                    Err(err) if err.kind == ErrorKind::TooManyRequests => refusal = err,
                    result => return result.map(Some),
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(PROXY_RETRY_MAX);
            }
        };
        tokio::select! {
            result = retry => return result,
            _ = client_gone(stream) => return Ok(None),
            _ = tokio::time::sleep(self.hold) => {}
        }
        Err(refusal)
    }

    fn report(&self, remote_port: u16, err: &CliError) {
        if err.kind != ErrorKind::TooManyRequests {
            tracing::warn!("port {remote_port}: {err}");
        } else if self.dropped.ready() {
            tracing::warn!(
                "port {remote_port}: {err}; dropped a connection after {}s. Close unused tabs or \
                 other `kletka proxy` processes",
                self.hold.as_secs()
            );
        }
    }
}

async fn client_gone(stream: &TcpStream) {
    loop {
        match stream.ready(Interest::READABLE | Interest::ERROR).await {
            Ok(ready) if !ready.is_read_closed() && !ready.is_error() => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            _ => return,
        }
    }
}

// A client that has fully closed looks like a half-close until a probe goes unanswered.
fn probe_client(stream: &TcpStream, every: Duration) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(every)
        .with_interval(every)
        .with_retries(4);
    if let Err(err) = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive) {
        tracing::debug!(%err, "proxy: cannot enable keepalive");
    }
}

pub async fn proxy_forward(
    client: &Client,
    vm_id: &Uuid,
    remote_port: u16,
    stream: TcpStream,
    gate: &ProxyGate,
) -> CliResult<()> {
    let Some((ws_write, ws_read)) = gate.open(client, vm_id, remote_port, &stream).await? else {
        return Ok(());
    };
    probe_client(&stream, PROXY_PROBE_EVERY);
    proxy_bridge(ws_write, ws_read, stream).await
}

async fn proxy_bridge(
    mut ws_write: WsWrite,
    mut ws_read: WsRead,
    stream: TcpStream,
) -> CliResult<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (mut tcp_read, mut tcp_write) = stream.into_split();
    let up = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let Ok(n) = tcp_read.read(&mut buf).await else {
                return Ok(());
            };
            tokio::select! {
                sent = ws_write.send(Message::Binary(buf[..n].to_vec().into())) => {
                    sent.map_err(lost)?;
                }
                _ = tcp_read.ready(Interest::ERROR) => return Ok(()),
            }
            if n == 0 {
                let _ = tcp_read.ready(Interest::ERROR).await;
                return Ok(());
            }
        }
    };
    let down = async {
        loop {
            match ws_read.next().await {
                Some(Ok(Message::Binary(data))) => {
                    if tcp_write.write_all(&data).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    };
    tokio::select! {
        result = up => result,
        _ = down => Ok(()),
    }
}

pub async fn serve_proxy(
    client: &Client,
    vm_id: Uuid,
    bind: std::net::Ipv4Addr,
    forwards: &[(u16, u16)],
) -> CliResult<()> {
    let mut listeners = Vec::new();
    for &(local, remote) in forwards {
        let listener = tokio::net::TcpListener::bind((bind, local))
            .await
            .map_err(|err| {
                let message = if err.kind() == std::io::ErrorKind::AddrInUse {
                    format!("port {local} on {bind} is already in use")
                } else {
                    format!("cannot listen on {bind}:{local}")
                };
                CliError::new(message).detail(err)
            })?;
        listeners.push((listener, remote));
    }

    let shutdown = async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    };
    forward_until(client, vm_id, &listeners, ProxyGate::default(), shutdown).await;
    Ok(())
}

async fn forward_until(
    client: &Client,
    vm_id: Uuid,
    listeners: &[(tokio::net::TcpListener, u16)],
    gate: ProxyGate,
    shutdown: impl std::future::Future<Output = ()> + Send,
) {
    let gate = Arc::new(gate);
    let mut connections = tokio::task::JoinSet::new();
    proxy_serve_loop(
        listeners,
        |stream, remote_port| {
            while connections.try_join_next().is_some() {}
            let client = client.clone();
            let gate = gate.clone();
            connections.spawn(async move {
                if let Err(err) = proxy_forward(&client, &vm_id, remote_port, stream, &gate).await {
                    gate.report(remote_port, &err);
                }
            });
        },
        shutdown,
    )
    .await;
}

const ACCEPT_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

async fn accept_any(
    listeners: &[(tokio::net::TcpListener, u16)],
) -> std::io::Result<(TcpStream, u16)> {
    use futures_util::future::{FutureExt as _, select_all};
    if listeners.is_empty() {
        return futures_util::future::pending().await;
    }
    let mut alive: Vec<&(tokio::net::TcpListener, u16)> = listeners.iter().collect();
    loop {
        let accepts = alive.iter().map(|&(listener, port)| {
            async move { listener.accept().await.map(|(stream, _)| (stream, *port)) }.boxed()
        });
        let (result, index, _) = select_all(accepts).await;
        match result {
            Ok(pair) => return Ok(pair),
            Err(err) => {
                let (_, port) = alive[index];
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
                ) {
                    tracing::debug!(port, %err, "proxy: transient accept error; retrying");
                    tokio::task::yield_now().await;
                    continue;
                }
                tracing::warn!(port, %err, "proxy: listener failed; skipping it");
                alive.remove(index);
                if alive.is_empty() {
                    return Err(err);
                }
            }
        }
    }
}

pub async fn proxy_serve_loop(
    listeners: &[(tokio::net::TcpListener, u16)],
    mut on_accept: impl FnMut(TcpStream, u16) + Send,
    shutdown: impl std::future::Future<Output = ()> + Send,
) {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            accepted = accept_any(listeners) => match accepted {
                Ok((stream, remote_port)) => on_accept(stream, remote_port),
                Err(err) => {
                    tracing::warn!(%err, "proxy: accept failed; retrying");
                    tokio::time::sleep(ACCEPT_RETRY_BACKOFF).await;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::Message as TMsg;

    #[test]
    fn ws_url_shapes() {
        let id = Uuid::nil();
        assert_eq!(
            ws_url("http://127.0.0.1:8080/", &id, "exec"),
            format!("ws://127.0.0.1:8080/v1/vms/{id}/exec")
        );
        assert_eq!(
            ws_url("https://ctl.example/", &id, "console"),
            format!("wss://ctl.example/v1/vms/{id}/console")
        );
    }

    async fn fake_relay<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(WebSocketStream<TcpStream>, String) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let header = match ws.next().await {
                Some(Ok(TMsg::Text(text))) => text.to_string(),
                other => panic!("expected a text header, got {other:?}"),
            };
            handler(ws, header).await;
        });
        (format!("http://{addr}"), task)
    }

    fn bytes_then_eof(bytes: &[u8]) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(4);
        tx.try_send(bytes.to_vec()).unwrap();
        rx
    }

    #[tokio::test]
    async fn exec_streams_stdin_and_returns_the_exit_code() {
        let (url, server) = fake_relay(|mut ws, header| async move {
            assert!(header.contains("\"pty\":false"), "{header}");
            assert!(header.contains("uname"), "{header}");
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    TMsg::Binary(data) if data.is_empty() => break,
                    TMsg::Binary(data) => ws.send(TMsg::Binary(data)).await.unwrap(),
                    _ => {}
                }
            }
            ws.send(TMsg::Text(r#"{"exit":3}"#.into())).await.unwrap();
        })
        .await;

        let client = Client::new(url, "tok");
        let code = exec(
            &client,
            &Uuid::new_v4(),
            &["uname".into()],
            bytes_then_eof(b"in"),
        )
        .await
        .unwrap();
        assert_eq!(code, 3);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn exec_without_trailer_is_an_error() {
        let (url, server) = fake_relay(|mut ws, _| async move {
            let _ = ws.close(None).await;
        })
        .await;
        let client = Client::new(url, "tok");
        let (_tx, rx) = mpsc::channel(1);
        let err = exec(&client, &Uuid::new_v4(), &["true".into()], rx)
            .await
            .unwrap_err();
        assert!(err.message.contains("ended before"), "{}", err.message);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn interactive_returns_the_trailer_code() {
        let (url, server) = fake_relay(|mut ws, header| async move {
            assert!(header.contains("\"pty\":true"), "{header}");
            ws.send(TMsg::Text(r#"{"exit":7}"#.into())).await.unwrap();
        })
        .await;
        let client = Client::new(url, "tok");
        let (_tx, rx) = mpsc::channel(1);
        let kind = SessionKind::Exec {
            cmd: vec!["sh".into()],
            pty: true,
        };
        let code = interactive(&client, &Uuid::new_v4(), kind, rx)
            .await
            .unwrap();
        assert_eq!(code, Some(7));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn interactive_ends_when_the_far_end_closes() {
        let (url, server) = fake_relay(|mut ws, header| async move {
            assert!(header.contains("\"serial\":true"), "{header}");
            ws.send(TMsg::Binary(b"guest says hi".to_vec().into()))
                .await
                .unwrap();
        })
        .await;
        let client = Client::new(url, "tok");
        let (_tx, rx) = mpsc::channel(1);
        let code = interactive(
            &client,
            &Uuid::new_v4(),
            SessionKind::Console { serial: true },
            rx,
        )
        .await
        .unwrap();
        assert_eq!(code, None);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejected_upgrade_surfaces_the_api_error() {
        use axum::response::IntoResponse as _;
        let app = axum::Router::new().fallback(|| async {
            (
                axum::http::StatusCode::CONFLICT,
                axum::Json(serde_json::json!({ "error": "vm is not running" })),
            )
                .into_response()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = Client::new(format!("http://{addr}"), "tok");
        let (_tx, rx) = mpsc::channel(1);
        let err = exec(&client, &Uuid::new_v4(), &[], rx).await.unwrap_err();
        assert_eq!(err.message, "vm is not running");
    }

    #[tokio::test]
    async fn proxy_forward_roundtrip() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (url, server) = fake_relay(|mut ws, header| async move {
            assert!(header.contains("\"tcp_port\":80"), "{header}");
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    TMsg::Binary(data) if data.is_empty() => break,
                    TMsg::Binary(data) => ws.send(TMsg::Binary(data)).await.unwrap(),
                    _ => {}
                }
            }
        })
        .await;
        let client = Client::new(url, "tok");

        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        let forward = tokio::spawn(async move {
            let (stream, _) = local.accept().await.unwrap();
            proxy_forward(&client, &Uuid::new_v4(), 80, stream, &ProxyGate::default())
                .await
                .unwrap();
        });
        let mut conn = TcpStream::connect(local_addr).await.unwrap();
        conn.write_all(b"proxy-ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"proxy-ping");
        conn.shutdown().await.unwrap();
        forward.await.unwrap();
        server.await.unwrap();
    }

    const VM: Uuid = Uuid::nil();

    async fn local_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    async fn within<T>(secs: u64, what: &str, future: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(secs), future)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    fn reset(stream: TcpStream) {
        socket2::SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    }

    async fn silent_relay() -> (String, tokio::sync::oneshot::Receiver<()>) {
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (url, _) = fake_relay(|mut ws, _| async move {
            let _ = seen_tx.send(());
            while let Some(Ok(_)) = ws.next().await {}
        })
        .await;
        (url, seen_rx)
    }

    #[tokio::test]
    async fn proxy_ends_when_the_local_client_resets() {
        let (url, connected) = silent_relay().await;
        let (local, stream) = local_pair().await;
        let forward = tokio::spawn(async move {
            let client = Client::new(url, "tok");
            proxy_forward(&client, &VM, 80, stream, &ProxyGate::default()).await
        });
        within(5, "session open", connected).await.unwrap();
        reset(local);
        within(5, "reset ends the session", forward)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn proxy_ends_when_a_reset_follows_the_half_close() {
        use tokio::io::AsyncWriteExt as _;

        let (url, connected) = silent_relay().await;
        let (mut local, stream) = local_pair().await;
        let forward = tokio::spawn(async move {
            let client = Client::new(url, "tok");
            proxy_forward(&client, &VM, 80, stream, &ProxyGate::default()).await
        });
        within(5, "session open", connected).await.unwrap();
        local.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!forward.is_finished(), "a half-close keeps the session");
        reset(local);
        within(5, "reset ends the session", forward)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxy_probe_tells_a_closed_client_from_a_half_closed_one() {
        use tokio::io::AsyncWriteExt as _;

        let bridge = |stream: TcpStream| async move {
            let (url, _connected) = silent_relay().await;
            let client = Client::new(url, "tok");
            let kind = SessionKind::Proxy { tcp_port: 80 };
            let (write, read) = open(&client, &VM, &header(kind)).await.unwrap();
            probe_client(&stream, Duration::from_secs(1));
            proxy_bridge(write, read, stream).await
        };
        let (closed, stream) = local_pair().await;
        let closed_bridge = tokio::spawn(bridge(stream));
        let orphan_secs: libc::c_int = 1;
        let set = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&closed),
                libc::IPPROTO_TCP,
                libc::TCP_LINGER2,
                (&raw const orphan_secs).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0);
        drop(closed);
        let (mut half_closed, stream) = local_pair().await;
        let half_closed_bridge = tokio::spawn(bridge(stream));
        half_closed.shutdown().await.unwrap();

        within(20, "probe notices the closed client", closed_bridge)
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!half_closed_bridge.is_finished());
        drop(half_closed);
    }

    #[tokio::test]
    async fn proxy_delivers_a_reply_sent_after_the_half_close() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (url, server) = fake_relay(|mut ws, _| async move {
            while let Some(Ok(TMsg::Binary(data))) = ws.next().await {
                if data.is_empty() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            ws.send(TMsg::Ping(Vec::new().into())).await.unwrap();
            ws.send(TMsg::Binary(b"late reply".to_vec().into()))
                .await
                .unwrap();
            ws.close(None).await.unwrap();
        })
        .await;
        let (mut local, stream) = local_pair().await;
        tokio::spawn(async move {
            let client = Client::new(url, "tok");
            proxy_forward(&client, &VM, 80, stream, &ProxyGate::default()).await
        });
        local.write_all(b"request").await.unwrap();
        local.shutdown().await.unwrap();
        let mut reply = Vec::new();
        within(5, "reply", local.read_to_end(&mut reply))
            .await
            .unwrap();
        assert_eq!(reply, b"late reply");
        server.await.unwrap();
    }

    async fn refusing_relay(
        status: u16,
        refusals: usize,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::response::IntoResponse as _;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = attempts.clone();
        let app = axum::Router::new().fallback(axum::routing::any(
            move |ws: axum::extract::ws::WebSocketUpgrade| async move {
                if seen.fetch_add(1, Ordering::SeqCst) < refusals {
                    return (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        axum::Json(serde_json::json!({ "error": "refused" })),
                    )
                        .into_response();
                }
                ws.on_upgrade(|mut ws| async move {
                    ws.recv().await;
                    let _ = ws
                        .send(axum::extract::ws::Message::Binary(b"open".to_vec().into()))
                        .await;
                })
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), attempts)
    }

    fn count(attempts: &std::sync::atomic::AtomicUsize) -> usize {
        attempts.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn proxy_holds_the_connection_until_a_429_clears() {
        use tokio::io::AsyncReadExt as _;

        let (url, attempts) = refusing_relay(429, 3).await;
        let (mut local, stream) = local_pair().await;
        let client = Client::new(url, "tok");
        let gate = ProxyGate::default();
        let forward = proxy_forward(&client, &VM, 80, stream, &gate);
        let mut reply = Vec::new();
        let (forwarded, read) = within(10, "the retry succeeds", async {
            tokio::join!(forward, local.read_to_end(&mut reply))
        })
        .await;
        forwarded.unwrap();
        read.unwrap();
        assert_eq!(reply, b"open");
        assert_eq!(count(&attempts), 4);
        assert!(!gate.held.ready(), "the hold was announced once");
    }

    #[tokio::test]
    async fn proxy_gives_up_on_a_429_after_the_hold() {
        let (url, attempts) = refusing_relay(429, usize::MAX).await;
        let (_local, stream) = local_pair().await;
        let client = Client::new(url, "tok");
        let gate = ProxyGate::new(Duration::from_millis(600));
        let forward = proxy_forward(&client, &VM, 80, stream, &gate);
        let err = within(5, "the hold is bounded", forward).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::TooManyRequests);
        assert_eq!(err.message, "refused");
        assert!(count(&attempts) > 1);
    }

    #[tokio::test]
    async fn proxy_does_not_retry_other_errors() {
        for status in [409, 500, 503] {
            let (url, attempts) = refusing_relay(status, usize::MAX).await;
            let (_local, stream) = local_pair().await;
            let client = Client::new(url, "tok");
            let gate = ProxyGate::default();
            let forward = proxy_forward(&client, &VM, 80, stream, &gate);
            within(5, "no hold", forward).await.unwrap_err();
            assert_eq!(count(&attempts), 1, "HTTP {status}");
        }
    }

    #[tokio::test]
    async fn held_connections_take_turns_and_stop_with_their_client() {
        use tokio::io::AsyncWriteExt as _;

        let (url, attempts) = refusing_relay(429, usize::MAX).await;
        let client = Client::new(url, "tok");
        let gate = Arc::new(ProxyGate::default());
        let mut locals = Vec::new();
        let mut held = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (mut local, stream) = local_pair().await;
            local.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            locals.push(local);
            let (client, gate) = (client.clone(), gate.clone());
            held.spawn(async move { proxy_forward(&client, &VM, 80, stream, &gate).await });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(held.try_join_next().is_none(), "all are held");
        let tries = count(&attempts);
        assert!((20..=25).contains(&tries), "{tries} attempts");

        drop(locals);
        within(5, "held connections end with their client", async {
            while let Some(result) = held.join_next().await {
                result.unwrap().unwrap();
            }
        })
        .await;
    }

    #[tokio::test]
    async fn shutdown_ends_held_connections() {
        use tokio::io::AsyncReadExt as _;

        let (url, attempts) = refusing_relay(429, usize::MAX).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(async move {
            let client = Client::new(url, "tok");
            forward_until(
                &client,
                VM,
                &[(listener, 80)],
                ProxyGate::default(),
                async move {
                    let _ = stopped.await;
                },
            )
            .await;
        });
        let mut local = TcpStream::connect(addr).await.unwrap();
        within(5, "a retry", async {
            while count(&attempts) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        stop.send(()).unwrap();
        within(5, "shutdown", serve).await.unwrap();
        let read = within(5, "the held connection closes", local.read(&mut [0u8; 1])).await;
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        let tries = count(&attempts);
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(count(&attempts), tries, "no retries after shutdown");
    }

    async fn dead_listener() -> (tokio::net::TcpListener, u16) {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let bad = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bad.local_addr().unwrap();
        let _probe = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(unsafe { std::fs::File::from_raw_fd(bad.as_raw_fd()) });
        (bad, addr.port())
    }

    #[tokio::test]
    async fn proxy_serve_loop_survives_a_dead_listener() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good.local_addr().unwrap();
        let (bad, bad_port) = dead_listener().await;
        let listeners: &'static [(tokio::net::TcpListener, u16)] =
            Box::leak(vec![(good, good_addr.port()), (bad, bad_port)].into_boxed_slice());

        let (tx, mut rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(proxy_serve_loop(
            listeners,
            move |stream, port| {
                let _ = tx.send((stream, port));
            },
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        let mut conn = TcpStream::connect(good_addr).await.unwrap();
        conn.write_all(b"ping").await.unwrap();
        let (mut stream, port) = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("serve loop alive")
            .expect("connection forwarded");
        assert_eq!(port, good_addr.port());
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), serve)
            .await
            .expect("serve loop ends on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn proxy_serve_loop_keeps_retrying_when_every_listener_is_dead() {
        let (bad, bad_port) = dead_listener().await;
        let listeners: &'static [(tokio::net::TcpListener, u16)] =
            Box::leak(vec![(bad, bad_port)].into_boxed_slice());

        let (tx, mut rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(proxy_serve_loop(
            listeners,
            move |stream, port| {
                let _ = tx.send((stream, port));
            },
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !serve.is_finished(),
            "serve loop must not exit on accept errors"
        );
        assert!(rx.try_recv().is_err(), "nothing should be accepted");

        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), serve)
            .await
            .expect("serve loop ends on shutdown")
            .unwrap();
    }
}
