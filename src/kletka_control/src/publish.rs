use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::request::Parts;
use axum::http::{Method, header};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::error::{ApiError, ApiResult};

const ACTIVITY_INTERVAL_SECS: i64 = 20;
const TARGET_TTL: Duration = Duration::from_secs(15);
const GATE_CLEANUP_AT: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishDomain {
    pub scheme: &'static str,
    domain: String,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMatch {
    Control,
    Published(String),
    Unknown,
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn normalize_host(raw: &str) -> String {
    let host = raw.trim();
    let host = host.split_once(':').map_or(host, |(host, _)| host);
    host.trim_end_matches('.').to_ascii_lowercase()
}

impl PublishDomain {
    pub fn from_env() -> Result<Option<Self>, String> {
        kletka_types::env_var("KLETKA_PUBLISH_DOMAIN")
            .map(|raw| Self::parse(&raw))
            .transpose()
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let explain = || {
            format!(
                "'{raw}' is not a base domain; use e.g. 'apps.example.com' or \
                 'http://apps.localhost:8080'"
            )
        };
        let value = raw.trim().trim_end_matches('/');
        let (scheme, authority) = match value.split_once("://") {
            None => ("https", value),
            Some(("https", rest)) => ("https", rest),
            Some(("http", rest)) => ("http", rest),
            Some(_) => return Err(explain()),
        };
        let port = match authority.split_once(':') {
            Some((_, port)) => Some(
                port.parse::<u16>()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or_else(explain)?,
            ),
            None => None,
        };
        let domain = normalize_host(authority);
        if domain.len() > 253 - 64 || !domain.split('.').all(is_label) {
            return Err(explain());
        }
        let default_port = if scheme == "https" { 443 } else { 80 };
        Ok(Self {
            scheme,
            domain,
            port: port.filter(|port| *port != default_port),
        })
    }

    pub fn authority(&self, name: &str) -> String {
        match self.port {
            Some(port) => format!("{name}.{}:{port}", self.domain),
            None => format!("{name}.{}", self.domain),
        }
    }

    pub fn url(&self, name: &str) -> String {
        format!("{}://{}", self.scheme, self.authority(name))
    }

    fn label<'a>(&self, host: &'a str) -> Option<&'a str> {
        host.strip_suffix(self.domain.as_str())?.strip_suffix('.')
    }

    fn covers_url(&self, url: &str) -> bool {
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        let authority = rest.split('/').next().unwrap_or(rest);
        self.label(&normalize_host(authority)).is_some()
    }

    pub fn reject_control_url(&self, control_url: &str) -> Result<(), String> {
        if self.covers_url(control_url) {
            return Err(format!(
                "the control plane's own URL {control_url} is inside *.{}; publish under a \
                 different domain",
                self.domain
            ));
        }
        Ok(())
    }

    pub fn match_host(&self, parts: &Parts) -> HostMatch {
        let hosts: Vec<String> = parts
            .uri
            .host()
            .map(normalize_host)
            .into_iter()
            .chain(
                parts
                    .headers
                    .get_all(header::HOST)
                    .iter()
                    .map(|value| normalize_host(&String::from_utf8_lossy(value.as_bytes()))),
            )
            .collect();
        let Some(label) = hosts.iter().find_map(|host| self.label(host)) else {
            return HostMatch::Control;
        };
        if is_label(label) && hosts.iter().all(|host| self.label(host) == Some(label)) {
            HostMatch::Published(label.to_string())
        } else {
            HostMatch::Unknown
        }
    }

    pub fn is_forged_request(&self, parts: &Parts) -> bool {
        let safe = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS)
            && !parts.headers.contains_key(header::UPGRADE);
        if safe || parts.headers.contains_key(header::AUTHORIZATION) {
            return false;
        }
        let text = |name: &str| parts.headers.get(name).and_then(|value| value.to_str().ok());
        match text("sec-fetch-site") {
            Some("same-origin" | "none") => false,
            Some(_) => true,
            None => text("origin")
                .is_some_and(|origin| origin == "null" || self.covers_url(origin)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PublishLimits {
    pub active_per_vm: usize,
    pub queued_per_vm: usize,
    pub queue_wait: Duration,
    pub connect_timeout: Duration,
    pub header_timeout: Duration,
    pub recheck: Duration,
}

impl Default for PublishLimits {
    fn default() -> Self {
        Self {
            active_per_vm: 64,
            queued_per_vm: 256,
            queue_wait: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(120),
            recheck: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Default)]
pub struct Publisher {
    domain: Option<PublishDomain>,
    pub limits: PublishLimits,
    gates: Mutex<HashMap<String, Arc<VmGate>>>,
}

impl Publisher {
    pub fn new(domain: Option<PublishDomain>) -> Self {
        Self {
            domain,
            ..Self::default()
        }
    }

    pub fn with_limits(mut self, limits: PublishLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn domain(&self) -> Option<&PublishDomain> {
        self.domain.as_ref()
    }

    pub fn require_domain(&self) -> ApiResult<&PublishDomain> {
        self.domain().ok_or_else(|| {
            ApiError::conflict(
                "publishing is not enabled on this control plane; an operator has to set \
                 KLETKA_PUBLISH_DOMAIN (Helm: api.publish.domain)",
            )
        })
    }

    pub fn gate(&self, vm_id: &str) -> Arc<VmGate> {
        let mut gates = self.gates.lock().expect("publish gates lock");
        if let Some(gate) = gates.get(vm_id) {
            return gate.clone();
        }
        if gates.len() >= GATE_CLEANUP_AT {
            gates.retain(|_, gate| Arc::strong_count(gate) > 1);
        }
        let gate = Arc::new(VmGate {
            active: Arc::new(Semaphore::new(self.limits.active_per_vm)),
            queue: Semaphore::new(self.limits.queued_per_vm),
            last_active: AtomicI64::new(0),
            target: tokio::sync::Mutex::new(None),
        });
        gates.insert(vm_id.to_string(), gate.clone());
        gate
    }
}

#[derive(Clone)]
pub struct Target {
    pub addr: String,
    pub secret: String,
}

pub struct VmGate {
    active: Arc<Semaphore>,
    queue: Semaphore,
    last_active: AtomicI64,
    target: tokio::sync::Mutex<Option<(Instant, Target)>>,
}

impl std::fmt::Debug for VmGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmGate")
            .field("available", &self.active.available_permits())
            .finish_non_exhaustive()
    }
}

impl VmGate {
    pub async fn admit(&self, wait: Duration) -> Option<OwnedSemaphorePermit> {
        if let Ok(permit) = self.active.clone().try_acquire_owned() {
            return Some(permit);
        }
        let _queued = self.queue.try_acquire().ok()?;
        tokio::time::timeout(wait, self.active.clone().acquire_owned())
            .await
            .ok()?
            .ok()
    }

    pub async fn target<F>(&self, lookup: F) -> ApiResult<(Target, bool)>
    where
        F: Future<Output = ApiResult<Target>>,
    {
        let mut cached = self.target.lock().await;
        if let Some((at, target)) = cached.as_ref()
            && at.elapsed() < TARGET_TTL
        {
            return Ok((target.clone(), true));
        }
        let target = lookup.await?;
        *cached = Some((Instant::now(), target.clone()));
        Ok((target, false))
    }

    pub async fn forget_target(&self) {
        *self.target.lock().await = None;
    }

    pub fn touch(&self, db: &sqlx::AnyPool, vm_id: &str) {
        let now = crate::db::now();
        let last = self.last_active.load(Ordering::Relaxed);
        if now - last < ACTIVITY_INTERVAL_SECS
            || self
                .last_active
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let update = crate::db::query("UPDATE vms SET last_active_at = ? WHERE id = ?")
            .bind(now)
            .bind(vm_id.to_string());
        let db = db.clone();
        tokio::spawn(async move {
            if let Err(err) = update.execute(&db).await {
                tracing::warn!(%err, "published activity not recorded");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    fn domain() -> PublishDomain {
        PublishDomain::parse("apps.example.com").unwrap()
    }

    fn parts(uri: &str, method: &str, headers: &[(&str, &str)]) -> Parts {
        let mut request = Request::builder().uri(uri).method(method);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(()).unwrap().into_parts().0
    }

    #[test]
    fn domains_parse_and_build_urls() {
        assert_eq!(domain().url("calm-fox"), "https://calm-fox.apps.example.com");
        assert_eq!(
            PublishDomain::parse("http://Apps.LocalHost:8080/")
                .unwrap()
                .url("calm-fox"),
            "http://calm-fox.apps.localhost:8080"
        );
        assert_eq!(
            PublishDomain::parse("https://apps.example.com:443").unwrap(),
            domain()
        );
        for bad in [
            "",
            "*.example.com",
            "ftp://example.com",
            "example.com/path",
            "example.com:0",
            "example..com",
            "exa mple.com",
        ] {
            assert!(PublishDomain::parse(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn control_url_must_stay_outside_the_published_domain() {
        assert!(domain().reject_control_url("https://x.apps.example.com").is_err());
        assert!(domain().reject_control_url("https://kletka.example.com").is_ok());
        assert!(domain().reject_control_url("").is_ok());
    }

    #[test]
    fn hosts_are_normalized_before_matching() {
        let host = |value: &str| domain().match_host(&parts("/", "GET", &[("host", value)]));
        let published = HostMatch::Published("calm-fox-2".to_string());
        for value in [
            "calm-fox-2.apps.example.com",
            "Calm-Fox-2.APPS.example.com:8443",
            "calm-fox-2.apps.example.com.",
            "calm-fox-2.apps.example.com.:443",
        ] {
            assert_eq!(host(value), published, "{value}");
        }
        for value in [
            "kletka.example.com",
            "apps.example.com",
            "evilapps.example.com",
            "calm.apps.example.com.evil.com",
            "[::1]:8080",
        ] {
            assert_eq!(host(value), HostMatch::Control, "{value}");
        }
        for value in ["a.b.apps.example.com", ".apps.example.com", "a_b.apps.example.com"] {
            assert_eq!(host(value), HostMatch::Unknown, "{value}");
        }
    }

    #[test]
    fn conflicting_hosts_never_reach_either_side() {
        let ambiguous = parts(
            "http://kletka.example.com/v1/vms",
            "GET",
            &[("host", "calm-fox.apps.example.com")],
        );
        assert_eq!(domain().match_host(&ambiguous), HostMatch::Unknown);
        let twice = parts(
            "/",
            "GET",
            &[
                ("host", "kletka.example.com"),
                ("host", "calm-fox.apps.example.com"),
            ],
        );
        assert_eq!(domain().match_host(&twice), HostMatch::Unknown);
    }

    #[test]
    fn forged_requests_are_recognized() {
        let forged = |method: &str, headers: &[(&str, &str)]| {
            domain().is_forged_request(&parts("/vms", method, headers))
        };
        let app = ("origin", "https://calm-fox.apps.example.com");
        assert!(forged("POST", &[app]));
        assert!(forged("POST", &[("origin", "null")]));
        assert!(forged("POST", &[("sec-fetch-site", "same-site")]));
        assert!(forged("GET", &[app, ("upgrade", "websocket")]));
        assert!(!forged("GET", &[app]));
        assert!(!forged("POST", &[]));
        assert!(!forged("POST", &[("origin", "https://kletka.example.com")]));
        assert!(!forged("POST", &[("sec-fetch-site", "same-origin"), ("origin", "null")]));
        assert!(!forged("POST", &[app, ("authorization", "Bearer x")]));
    }
}
