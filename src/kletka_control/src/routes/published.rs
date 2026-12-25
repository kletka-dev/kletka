use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header};
use axum::response::{IntoResponse, Response};
use futures_util::{Sink, Stream};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use kletka_types::{SessionHeader, SessionKind};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tower::ServiceExt as _;

use crate::auth::{NAMESPACE_COOKIE, TOKEN_COOKIE};
use crate::publish::{HostMatch, PublishDomain, Target, VmGate};
use crate::state::AppState;

const MAX_FRAME_BYTES: usize = 64 * 1024;
const KLETKA_TOKEN_LEN: usize = 64;

const HOP_BY_HOP: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PORT: HeaderName = HeaderName::from_static("x-forwarded-port");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

#[derive(Clone)]
pub struct Front {
    pub state: AppState,
    pub app: Router,
}

struct Failure(StatusCode, &'static str);

const NOT_FOUND: Failure = Failure(StatusCode::NOT_FOUND, "nothing is published here");
const NOT_RUNNING: Failure = Failure(
    StatusCode::SERVICE_UNAVAILABLE,
    "this app is not running right now",
);
const BUSY: Failure = Failure(
    StatusCode::SERVICE_UNAVAILABLE,
    "this app is handling too many requests; try again shortly",
);
const NO_ANSWER: Failure = Failure(StatusCode::BAD_GATEWAY, "this app is not responding");
const TOO_SLOW: Failure = Failure(
    StatusCode::GATEWAY_TIMEOUT,
    "this app took too long to respond",
);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (
            self.0,
            [(header::CACHE_CONTROL, "no-store")],
            format!("{}\n", self.1),
        )
            .into_response()
    }
}

pub async fn dispatch(State(front): State<Front>, request: Request) -> Response {
    let Front { state, app } = front;
    let (parts, body) = request.into_parts();
    let publisher = state.publish.clone();
    let Some(domain) = publisher.domain() else {
        return control(app, Request::from_parts(parts, body)).await;
    };
    match domain.match_host(&parts) {
        HostMatch::Published(name) => forward(&state, domain, &name, parts, body)
            .await
            .unwrap_or_else(IntoResponse::into_response),
        HostMatch::Unknown => NOT_FOUND.into_response(),
        HostMatch::Control if domain.is_forged_request(&parts) => (
            StatusCode::FORBIDDEN,
            "cross-site requests to the control plane are not allowed\n",
        )
            .into_response(),
        HostMatch::Control => control(app, Request::from_parts(parts, body)).await,
    }
}

async fn control(app: Router, request: Request) -> Response {
    let mut response = match app.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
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

async fn forward(
    state: &AppState,
    domain: &PublishDomain,
    name: &str,
    mut parts: Parts,
    body: Body,
) -> Result<Response, Failure> {
    if parts.method == Method::CONNECT {
        return Err(Failure(
            StatusCode::METHOD_NOT_ALLOWED,
            "CONNECT is not supported",
        ));
    }
    let limits = state.publish.limits;
    let (vm_id, port) = lookup(state, name).await?;
    let gate = state.publish.gate(&vm_id);
    let permit = gate.admit(limits.queue_wait).await.ok_or(BUSY)?;
    let meter = Meter::new(state, gate, vm_id);
    let stream = tokio::time::timeout(limits.connect_timeout, connect(state, &meter, port))
        .await
        .map_err(|_| NO_ANSWER)??;

    let upgrade = wants_websocket(&parts.headers);
    let client = parts
        .extensions
        .remove::<hyper::upgrade::OnUpgrade>()
        .filter(|_| upgrade);
    let request = outbound_request(state, domain, name, parts, body, upgrade).await;

    let (mut sender, connection) =
        http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| NO_ANSWER)?;
    let revocation = revoked(state.db.clone(), name.to_string(), limits.recheck);
    let connection = AbortOnDrop(tokio::spawn(async move {
        tokio::select! {
            result = connection.with_upgrades() => {
                if let Err(err) = result {
                    tracing::debug!(%err, "published connection ended");
                }
            }
            () = revocation => {}
        }
    }));

    let mut response = {
        let mut pending = std::pin::pin!(sender.send_request(request));
        loop {
            let left = limits.header_timeout.saturating_sub(meter.write_idle());
            tokio::select! {
                result = &mut pending => break result.map_err(|err| {
                    tracing::debug!(name, %err, "published request failed");
                    NO_ANSWER
                })?,
                () = tokio::time::sleep(left) => {
                    if meter.write_idle() >= limits.header_timeout {
                        return Err(TOO_SLOW);
                    }
                }
            }
        }
    };
    let guard = Guard {
        _sender: sender,
        _connection: connection,
        _permit: permit,
    };

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let client = client.ok_or(NO_ANSWER)?;
        let upstream = hyper::upgrade::on(&mut response);
        let revocation = revoked(state.db.clone(), name.to_string(), limits.recheck);
        let connect_timeout = limits.connect_timeout;
        tokio::spawn(async move {
            let _guard = guard;
            let both = futures_util::future::try_join(client, upstream);
            if let Ok(Ok((client, upstream))) = tokio::time::timeout(connect_timeout, both).await {
                tokio::select! {
                    () = bridge(client, upstream) => {}
                    () = revocation => {}
                }
            }
        });
        let (mut parts, _) = response.into_parts();
        clean_response_headers(&mut parts.headers);
        set_websocket_upgrade(&mut parts.headers);
        return Ok(Response::from_parts(parts, Body::empty()));
    }

    let (mut parts, body) = response.into_parts();
    clean_response_headers(&mut parts.headers);
    parts.version = Version::HTTP_11;
    Ok(Response::from_parts(
        parts,
        Body::new(GuardedBody {
            inner: body,
            _guard: guard,
        }),
    ))
}

async fn lookup(state: &AppState, name: &str) -> Result<(String, u16), Failure> {
    let row: Option<(String, i64, String)> = crate::db::query_as(
        "SELECT vms.id, publications.port, vms.status FROM publications \
         JOIN vms ON vms.id = publications.vm_id WHERE publications.name = ?",
    )
    .bind(name.to_string())
    .fetch_optional(&state.db)
    .await
    .map_err(|err| {
        tracing::warn!(%err, "published lookup failed");
        NOT_RUNNING
    })?;
    let (vm_id, port, status) = row.ok_or(NOT_FOUND)?;
    if status != "running" {
        return Err(NOT_RUNNING);
    }
    Ok((vm_id, u16::try_from(port).map_err(|_| NOT_FOUND)?))
}

async fn revoked(db: sqlx::AnyPool, name: String, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        let row: Result<Option<i64>, _> =
            crate::db::query_scalar("SELECT port FROM publications WHERE name = ?")
                .bind(name.clone())
                .fetch_optional(&db)
                .await;
        if matches!(row, Ok(None)) {
            return;
        }
    }
}

async fn connect(state: &AppState, meter: &Meter, port: u16) -> Result<NodeStream, Failure> {
    let vm_id: uuid::Uuid = meter.vm_id.parse().map_err(|_| NOT_FOUND)?;
    loop {
        let lookup = async {
            let (_, addr, secret) = state.provisioner.relay_target(&vm_id).await?;
            Ok(Target { addr, secret })
        };
        let (target, cached) = meter.gate.target(lookup).await.map_err(|err| {
            tracing::warn!(vm = %vm_id, err = %err.message, "published vm has no agent");
            NOT_RUNNING
        })?;
        match open_session(&target, &vm_id, port).await {
            Ok(ws) => {
                return Ok(NodeStream {
                    ws,
                    unread: Bytes::new(),
                    closed: false,
                    meter: meter.clone(),
                });
            }
            Err(err) => {
                meter.gate.forget_target().await;
                if !cached {
                    tracing::warn!(vm = %vm_id, %err, "published vm agent dial failed");
                    return Err(NO_ANSWER);
                }
            }
        }
    }
}

type NodeSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn open_session(
    target: &Target,
    vm_id: &uuid::Uuid,
    tcp_port: u16,
) -> Result<NodeSocket, Box<dyn std::error::Error + Send + Sync>> {
    use futures_util::SinkExt as _;

    let url = format!(
        "{}/internal/session?vm={vm_id}",
        super::relay::http_to_ws(&target.addr)
    );
    let mut request = url.into_client_request()?;
    request
        .headers_mut()
        .insert("x-node-secret", target.secret.parse()?);
    let (mut ws, _) = tokio_tungstenite::connect_async_with_config(request, None, true).await?;
    let header = SessionHeader {
        session_id: None,
        kind: SessionKind::Proxy { tcp_port },
        pty_cols: None,
        pty_rows: None,
        term: None,
        colorterm: None,
    };
    ws.send(Message::Text(serde_json::to_string(&header)?.into()))
        .await?;
    Ok(ws)
}

fn wants_websocket(headers: &HeaderMap) -> bool {
    let has_token = |name: HeaderName, token: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|part| part.trim().eq_ignore_ascii_case(token))
    };
    has_token(header::CONNECTION, "upgrade") && has_token(header::UPGRADE, "websocket")
}

fn set_websocket_upgrade(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        headers.remove(header::CONTENT_LENGTH);
    }
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in listed.iter().chain(&HOP_BY_HOP) {
        headers.remove(name);
    }
}

fn strip_kletka_cookies(headers: &mut HeaderMap) {
    let header::Entry::Occupied(entry) = headers.entry(header::COOKIE) else {
        return;
    };
    let kept: Vec<HeaderValue> = entry
        .remove_entry_mult()
        .1
        .filter_map(|value| {
            let pairs: Vec<&[u8]> = value
                .as_bytes()
                .split(|byte| *byte == b';')
                .map(<[u8]>::trim_ascii)
                .filter(|pair| {
                    let name = pair.split(|byte| *byte == b'=').next().unwrap_or_default();
                    let name = name.trim_ascii();
                    !pair.is_empty()
                        && name != TOKEN_COOKIE.as_bytes()
                        && name != NAMESPACE_COOKIE.as_bytes()
                })
                .collect();
            HeaderValue::from_bytes(&pairs.join(&b"; "[..]))
                .ok()
                .filter(|value| !value.is_empty())
        })
        .collect();
    for value in kept {
        headers.append(header::COOKIE, value);
    }
}

async fn strip_kletka_token(state: &AppState, headers: &mut HeaderMap) {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .map(|(_, token)| token.trim())
        .filter(|token| {
            token.len() == KLETKA_TOKEN_LEN && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
    if let Some(token) = token
        && crate::auth::lookup_token(state, token).await.is_some()
    {
        headers.remove(header::AUTHORIZATION);
    }
}

fn set_forwarded_headers(domain: &PublishDomain, name: &str, parts: &mut Parts) {
    let client_ip = crate::ratelimit::client_ip(parts).to_string();
    let mut chain: Vec<String> = Vec::new();
    if crate::audit::trust_forwarded_for() {
        chain.extend(
            parts
                .headers
                .get_all(X_FORWARDED_FOR)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_string),
        );
    }
    chain.extend(crate::audit::peer_ip(parts).map(|ip| ip.to_string()));
    let headers = &mut parts.headers;
    for name in [header::FORWARDED, X_FORWARDED_FOR, X_FORWARDED_PORT] {
        headers.remove(name);
    }
    let authority = domain.authority(name);
    for (header, value) in [
        (header::HOST, authority.as_str()),
        (X_FORWARDED_HOST, authority.as_str()),
        (X_FORWARDED_PROTO, domain.scheme),
        (X_REAL_IP, client_ip.as_str()),
        (X_FORWARDED_FOR, chain.join(", ").as_str()),
    ] {
        match HeaderValue::from_str(value) {
            Ok(value) if !value.is_empty() => headers.insert(header, value),
            _ => headers.remove(header),
        };
    }
}

async fn outbound_request(
    state: &AppState,
    domain: &PublishDomain,
    name: &str,
    mut parts: Parts,
    body: Body,
    upgrade: bool,
) -> hyper::Request<Body> {
    strip_hop_by_hop(&mut parts.headers);
    parts.headers.remove(header::EXPECT);
    strip_kletka_cookies(&mut parts.headers);
    strip_kletka_token(state, &mut parts.headers).await;
    set_forwarded_headers(domain, name, &mut parts);
    if upgrade {
        set_websocket_upgrade(&mut parts.headers);
    }
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse()
        .unwrap_or(Uri::from_static("/"));
    let mut request = hyper::Request::new(body);
    *request.method_mut() = parts.method;
    *request.uri_mut() = path;
    *request.headers_mut() = parts.headers;
    request
}

fn clean_response_headers(headers: &mut HeaderMap) {
    strip_hop_by_hop(headers);
    headers.remove("clear-site-data");
    let header::Entry::Occupied(entry) = headers.entry(header::SET_COOKIE) else {
        return;
    };
    let cookies: Vec<HeaderValue> = entry
        .remove_entry_mult()
        .1
        .filter_map(|value| host_only_cookie(&value))
        .collect();
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
}

fn host_only_cookie(value: &HeaderValue) -> Option<HeaderValue> {
    let kept: Vec<&[u8]> = value
        .as_bytes()
        .split(|byte| *byte == b';')
        .enumerate()
        .filter(|(index, attribute)| {
            let name = attribute
                .split(|byte| *byte == b'=')
                .next()
                .unwrap_or_default();
            *index == 0 || !name.trim_ascii().eq_ignore_ascii_case(b"domain")
        })
        .map(|(_, attribute)| attribute)
        .collect();
    HeaderValue::from_bytes(&kept.join(&b';')).ok()
}

async fn bridge(client: Upgraded, upstream: Upgraded) {
    let (mut client_rd, mut client_wr) = tokio::io::split(TokioIo::new(client));
    let (mut upstream_rd, mut upstream_wr) = tokio::io::split(TokioIo::new(upstream));
    tokio::select! {
        _ = tokio::io::copy(&mut client_rd, &mut upstream_wr) => {}
        _ = tokio::io::copy(&mut upstream_rd, &mut client_wr) => {}
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), client_wr.shutdown()).await;
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Guard {
    _sender: SendRequest<Body>,
    _connection: AbortOnDrop,
    _permit: OwnedSemaphorePermit,
}

struct GuardedBody {
    inner: Incoming,
    _guard: Guard,
}

impl HttpBody for GuardedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone)]
struct Meter {
    db: sqlx::AnyPool,
    gate: Arc<VmGate>,
    vm_id: String,
    started: Instant,
    last_write_ms: Arc<AtomicU64>,
}

impl Meter {
    fn new(state: &AppState, gate: Arc<VmGate>, vm_id: String) -> Self {
        Self {
            db: state.db.clone(),
            gate,
            vm_id,
            started: Instant::now(),
            last_write_ms: Arc::default(),
        }
    }

    fn touch(&self) {
        self.gate.touch(&self.db, &self.vm_id);
    }

    fn wrote(&self) {
        self.last_write_ms
            .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
        self.touch();
    }

    fn write_idle(&self) -> Duration {
        self.started
            .elapsed()
            .saturating_sub(Duration::from_millis(
                self.last_write_ms.load(Ordering::Relaxed),
            ))
    }
}

struct NodeStream {
    ws: NodeSocket,
    unread: Bytes,
    closed: bool,
    meter: Meter,
}

impl AsyncRead for NodeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.unread.is_empty() {
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => {
                    self.meter.touch();
                    self.unread = data;
                }
                Some(Ok(Message::Close(frame))) => {
                    if let Some(frame) = frame {
                        tracing::debug!(vm = %self.meter.vm_id, reason = %frame.reason, "published session closed");
                    }
                    self.closed = true;
                }
                Some(Ok(_)) => {}
                Some(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                None => self.closed = true,
            }
        }
        let len = self.unread.len().min(buf.remaining());
        buf.put_slice(&self.unread.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NodeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(io::Error::other)?;
        let len = buf.len().min(MAX_FRAME_BYTES);
        Pin::new(&mut self.ws)
            .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..len])))
            .map_err(io::Error::other)?;
        self.meter.wrote();
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::{K8sConfig, K8sProvisioner, pod_name};
    use crate::publish::{PublishLimits, Publisher};
    use axum::extract::ws::{Message as AxumMessage, WebSocketUpgrade};
    use axum::routing::{any, get, post};
    use futures_util::{SinkExt as _, StreamExt as _};
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::AsyncReadExt as _;

    const HOST: &str = "calm-fox-abc.apps.example.com";
    const SECRET: &str = "t0k3n";

    struct Harness {
        front: SocketAddr,
        state: AppState,
        vm_id: String,
        sessions: Arc<AtomicUsize>,
        dir: std::path::PathBuf,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Harness {
        fn request(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap()
                .request(method.parse().unwrap(), format!("http://{}{path}", self.front))
                .header("host", HOST)
                .timeout(Duration::from_secs(20))
        }

        async fn wait_for_sessions(&self, expected: usize) {
            for _ in 0..200 {
                if self.sessions.load(Ordering::SeqCst) == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!(
                "{} sessions open, expected {expected}",
                self.sessions.load(Ordering::SeqCst)
            );
        }
    }

    async fn guest_app() -> SocketAddr {
        async fn headers(request: Request) -> Response {
            let (parts, _) = request.into_parts();
            let lines: Vec<String> = parts
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
                .collect();
            format!("{} {}\n{}", parts.method, parts.uri, lines.join("\n")).into_response()
        }
        async fn cookies() -> Response {
            Response::builder()
                .header("set-cookie", "sid=1; Path=/; Domain=example.com; HttpOnly")
                .header("set-cookie", "theme=dark")
                .header("clear-site-data", "\"cookies\"")
                .header("x-app", "yes")
                .header("connection", "x-internal")
                .header("x-internal", "1")
                .body(Body::empty())
                .unwrap()
        }
        async fn events() -> Response {
            let stream = futures_util::stream::once(async {
                Ok::<_, std::convert::Infallible>(Bytes::from_static(b"data: one\n\n"))
            })
            .chain(futures_util::stream::pending());
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .unwrap()
        }
        async fn large() -> Response {
            let chunk = Bytes::from(vec![7u8; 64 * 1024]);
            Body::from_stream(futures_util::stream::iter(
                (0..256).map(move |_| Ok::<_, std::convert::Infallible>(chunk.clone())),
            ))
            .into_response()
        }
        async fn upload(body: Body) -> String {
            let mut total = 0;
            let mut stream = body.into_data_stream();
            while let Some(chunk) = stream.next().await {
                total += chunk.unwrap().len();
            }
            total.to_string()
        }
        async fn ws(ws: WebSocketUpgrade) -> Response {
            ws.on_upgrade(|mut socket| async move {
                while let Some(Ok(message)) = socket.recv().await {
                    if let AxumMessage::Text(text) = message {
                        let reply = format!("echo {text}");
                        if socket.send(AxumMessage::Text(reply.into())).await.is_err() {
                            break;
                        }
                    }
                }
            })
        }
        async fn hang() {
            std::future::pending::<()>().await;
        }
        let app = Router::new()
            .route("/cookies", get(cookies))
            .route("/events", get(events))
            .route("/large", get(large))
            .route("/upload", post(upload))
            .route("/ws", get(ws))
            .route("/hang", get(hang))
            .fallback(any(headers));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[allow(clippy::result_large_err)]
    async fn agent_session(stream: TcpStream, vm_id: String, guest: SocketAddr) {
        use tokio_tungstenite::tungstenite::handshake::server;

        let mut ws = tokio_tungstenite::accept_hdr_async(
            stream,
            |request: &server::Request, response: server::Response| {
                assert_eq!(request.uri().query(), Some(format!("vm={vm_id}").as_str()));
                assert_eq!(request.headers()["x-node-secret"], SECRET);
                Ok(response)
            },
        )
        .await
        .unwrap();
        let Some(Ok(Message::Text(header))) = ws.next().await else {
            panic!("no session header");
        };
        let header: SessionHeader = serde_json::from_str(&header).unwrap();
        let SessionKind::Proxy { tcp_port } = header.kind else {
            panic!("unexpected kind {:?}", header.kind);
        };
        if tcp_port != 8080 {
            let _ = ws.close(None).await;
            return;
        }
        let (mut rd, mut wr) = TcpStream::connect(guest).await.unwrap().into_split();
        let mut buf = vec![0u8; 8192];
        loop {
            tokio::select! {
                message = ws.next() => match message {
                    Some(Ok(Message::Binary(data))) if data.is_empty() => {
                        let _ = wr.shutdown().await;
                    }
                    Some(Ok(Message::Binary(data))) => {
                        if wr.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                },
                read = rd.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(len) => {
                        let data = Bytes::copy_from_slice(&buf[..len]);
                        if ws.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                },
            }
        }
        let _ = ws.close(None).await;
    }

    async fn harness(node_ip: &str, limits: PublishLimits) -> Harness {
        let guest = guest_app().await;
        let vm = uuid::Uuid::new_v4();
        let vm_id = vm.to_string();
        let sessions = Arc::new(AtomicUsize::new(0));
        let agent = tokio::net::TcpListener::bind(format!("{node_ip}:8081"))
            .await
            .unwrap();
        tokio::spawn({
            let (sessions, vm_id) = (sessions.clone(), vm_id.clone());
            async move {
                loop {
                    let (stream, _) = agent.accept().await.unwrap();
                    let (sessions, vm_id) = (sessions.clone(), vm_id.clone());
                    sessions.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        agent_session(stream, vm_id, guest).await;
                        sessions.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            }
        });

        let pod = pod_name(&vm);
        let pod_json = serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": { "name": pod, "namespace": "kletka-vms" },
            "status": { "phase": "Running", "podIP": node_ip }
        });
        let secret_json = serde_json::json!({
            "apiVersion": "v1", "kind": "Secret",
            "metadata": { "name": format!("{pod}-token"), "namespace": "kletka-vms" },
            "data": { "token": "dDBrM24=" }
        });
        let kube_client = kube::Client::new(
            tower::service_fn(move |request: axum::http::Request<kube::client::Body>| {
                let body = if request.uri().path().contains("/secrets/") {
                    secret_json.to_string()
                } else {
                    pod_json.to_string()
                };
                async move {
                    Ok::<_, tower::BoxError>(
                        axum::http::Response::builder()
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(body.into_bytes()))
                            .unwrap(),
                    )
                }
            }),
            "kletka-vms".to_string(),
        );

        let dir = std::env::temp_dir().join(format!("kletka-pub-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::db::connect(&format!("sqlite:{}/t.db?mode=rwc", dir.display()))
            .await
            .unwrap();
        for sql in [
            "INSERT INTO namespaces (id, name, created_at) VALUES ('ns', 'ns', 0)",
            "INSERT INTO vms (id, namespace_id, name, status, created_at, last_active_at) \
             VALUES (?, 'ns', 'web', 'running', 0, 0)",
            "INSERT INTO publications (vm_id, name, port, created_at) \
             VALUES (?, 'calm-fox-abc', 8080, 0)",
            "INSERT INTO publications (vm_id, name, port, created_at) \
             VALUES (?, 'closed-port', 9, 0)",
        ] {
            let mut query = crate::db::query(sql);
            if sql.contains('?') {
                query = query.bind(vm_id.clone());
            }
            query.execute(&db).await.unwrap();
        }

        let domain = PublishDomain::parse("apps.example.com").unwrap();
        let state = AppState::new(
            db,
            Arc::new(K8sProvisioner::for_tests_with_client(
                K8sConfig::default(),
                kube_client,
            )),
            "test-admin".to_string(),
            crate::ratelimit::RateLimits::disabled(),
            Default::default(),
            Default::default(),
        )
        .with_publisher(Publisher::new(Some(domain)).with_limits(limits));
        let app = crate::router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Harness {
            front,
            state,
            vm_id,
            sessions,
            dir,
        }
    }

    #[tokio::test]
    async fn requests_reach_the_guest_without_kletka_credentials() {
        let h = harness("127.0.9.1", PublishLimits::default()).await;
        let user = uuid::Uuid::new_v4();
        crate::db::query("INSERT INTO users (id, email, created_at) VALUES (?, 'x@x', 0)")
            .bind(user.to_string())
            .execute(&h.state.db)
            .await
            .unwrap();
        let token = crate::auth::mint_token(&h.state.db, &user).await.unwrap();
        let seen = h
            .request("GET", "/v1/vms?x=1")
            .header("cookie", format!("a=1; kletka_token={token}; kletka_ns=acme; b=2"))
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-for", "6.6.6.6")
            .header("x-forwarded-proto", "gopher")
            .header("connection", "x-secret-hop")
            .header("x-secret-hop", "1")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(seen.starts_with("GET /v1/vms?x=1\n"), "{seen}");
        for expected in [
            "host: calm-fox-abc.apps.example.com",
            "cookie: a=1; b=2",
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-proto: https",
            "x-forwarded-host: calm-fox-abc.apps.example.com",
        ] {
            assert!(seen.lines().any(|line| line == expected), "{expected}: {seen}");
        }
        for leaked in [token.as_str(), "kletka_ns", "x-secret-hop", "6.6.6.6", SECRET] {
            assert!(!seen.contains(leaked), "{leaked}: {seen}");
        }

        let seen = h
            .request("GET", "/")
            .header("authorization", format!("Bearer {}", "a".repeat(64)))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(seen.contains("authorization: Bearer aaaa"), "{seen}");

        let mut active = 0i64;
        for _ in 0..100 {
            active = crate::db::query_scalar("SELECT last_active_at FROM vms WHERE id = ?")
                .bind(h.vm_id.clone())
                .fetch_one(&h.state.db)
                .await
                .unwrap();
            if active > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(active > 0, "published traffic counts as activity");
        let sessions: i64 = crate::db::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&h.state.db)
            .await
            .unwrap();
        assert_eq!(sessions, 0, "published traffic uses no interactive session");
    }

    #[tokio::test]
    async fn response_headers_cannot_touch_the_parent_domain() {
        let h = harness("127.0.9.2", PublishLimits::default()).await;
        let response = h.request("GET", "/cookies").send().await.unwrap();
        let headers = response.headers();
        let cookies: Vec<_> = headers
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(cookies, ["sid=1; Path=/; HttpOnly", "theme=dark"]);
        assert_eq!(headers["x-app"], "yes");
        assert!(!headers.contains_key("clear-site-data"));
        assert!(!headers.contains_key("x-internal"));
    }

    #[tokio::test]
    async fn bodies_stream_both_ways_and_disconnects_tear_down() {
        let h = harness("127.0.9.3", PublishLimits::default()).await;
        let mut events = h.request("GET", "/events").send().await.unwrap();
        assert_eq!(
            events.chunk().await.unwrap().unwrap().as_ref(),
            b"data: one\n\n",
            "the first event arrives while the response is still open"
        );
        h.wait_for_sessions(1).await;
        drop(events);
        h.wait_for_sessions(0).await;

        let large = h.request("GET", "/large").send().await.unwrap();
        assert_eq!(large.bytes().await.unwrap().len(), 16 * 1024 * 1024);

        let chunk = Bytes::from(vec![1u8; 64 * 1024]);
        let body = reqwest::Body::wrap_stream(futures_util::stream::iter(
            (0..80).map(move |_| Ok::<_, std::convert::Infallible>(chunk.clone())),
        ));
        let sent = h.request("POST", "/upload").body(body).send().await.unwrap();
        assert_eq!(sent.text().await.unwrap(), (80 * 64 * 1024).to_string());

        let hanging = h.request("GET", "/hang").timeout(Duration::from_millis(500));
        assert!(hanging.send().await.is_err());
        h.wait_for_sessions(0).await;
    }

    #[tokio::test]
    async fn websockets_upgrade_end_to_end() {
        let h = harness("127.0.9.4", PublishLimits::default()).await;
        let mut request = format!("ws://{}/ws", h.front).into_client_request().unwrap();
        request.headers_mut().insert("host", HOST.parse().unwrap());
        let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        for text in ["one", "two"] {
            ws.send(Message::Text(text.into())).await.unwrap();
            let reply = ws.next().await.unwrap().unwrap();
            assert_eq!(reply, Message::Text(format!("echo {text}").into()));
        }
        h.wait_for_sessions(1).await;
        drop(ws);
        h.wait_for_sessions(0).await;
    }

    #[tokio::test]
    async fn published_hosts_and_the_control_plane_stay_apart() {
        let h = harness("127.0.9.5", PublishLimits::default()).await;
        let status = async |request: reqwest::RequestBuilder| request.send().await.unwrap().status();
        let http = reqwest::Client::new();
        let raw = |host: &str, method: &str, path: &str| {
            http.request(method.parse().unwrap(), format!("http://{}{path}", h.front))
                .header("host", host)
        };

        let unknown = "no-such-app.apps.example.com";
        for path in ["/", "/healthz", "/login", "/v1/version"] {
            assert_eq!(status(raw(unknown, "GET", path)).await, StatusCode::NOT_FOUND);
        }
        let published = raw(HOST, "GET", "/healthz").send().await.unwrap();
        assert!(!published.headers().contains_key("x-frame-options"));
        assert!(published.text().await.unwrap().starts_with("GET /healthz"));
        let posted = raw(HOST, "POST", "/healthz").send().await.unwrap();
        assert!(!posted.headers().contains_key("allow"));

        let control = "kletka.example.com";
        let page = raw(control, "GET", "/healthz").send().await.unwrap();
        assert_eq!(page.headers()["x-frame-options"], "SAMEORIGIN");
        assert_eq!(page.text().await.unwrap(), "ok");
        let origin = format!("https://{HOST}");
        let forged = raw(control, "POST", "/logout").header("origin", &origin);
        assert_eq!(status(forged).await, StatusCode::FORBIDDEN);
        let hijack = raw(control, "GET", "/v1/vms/web/exec")
            .header("origin", &origin)
            .header("connection", "upgrade")
            .header("upgrade", "websocket");
        assert_eq!(status(hijack).await, StatusCode::FORBIDDEN);
        assert_ne!(
            status(raw(control, "POST", "/logout")).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn dead_ports_and_stopped_vms_fail_cleanly() {
        let limits = PublishLimits {
            header_timeout: Duration::from_millis(400),
            ..Default::default()
        };
        let h = harness("127.0.9.6", limits).await;
        let http = reqwest::Client::new();
        let dead = http
            .get(format!("http://{}/", h.front))
            .header("host", "closed-port.apps.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(dead.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(dead.text().await.unwrap(), "this app is not responding\n");

        let hung = h.request("GET", "/hang").send().await.unwrap();
        assert_eq!(hung.status(), StatusCode::GATEWAY_TIMEOUT);
        h.wait_for_sessions(0).await;

        crate::db::query("UPDATE vms SET status = 'stopped'")
            .execute(&h.state.db)
            .await
            .unwrap();
        let stopped = h.request("GET", "/").send().await.unwrap();
        assert_eq!(stopped.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn concurrency_is_capped_and_unpublishing_cuts_streams() {
        let limits = PublishLimits {
            active_per_vm: 1,
            queue_wait: Duration::from_millis(100),
            recheck: Duration::from_millis(200),
            ..Default::default()
        };
        let h = harness("127.0.9.7", limits).await;
        let mut events = h.request("GET", "/events").send().await.unwrap();
        events.chunk().await.unwrap();
        let busy = h.request("GET", "/").send().await.unwrap();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);

        crate::db::query("DELETE FROM publications WHERE name = 'calm-fox-abc'")
            .execute(&h.state.db)
            .await
            .unwrap();
        assert!(!matches!(events.chunk().await, Ok(Some(_))));
        h.wait_for_sessions(0).await;
        let gone = h.request("GET", "/").send().await.unwrap();
        assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    }
}
