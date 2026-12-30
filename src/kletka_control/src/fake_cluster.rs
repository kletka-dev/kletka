//! An in-memory stand-in for the Kubernetes API, for tests that need objects to stick.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::{Method, Request, Response};
use kube::client::Body;
use serde_json::{Value, json};

use crate::k8s::{K8sConfig, K8sProvisioner};

type Refusal = (Method, String, u16);

#[derive(Clone, Default)]
pub struct FakeCluster {
    objects: Arc<Mutex<BTreeMap<String, Value>>>,
    refusal: Arc<Mutex<Option<Refusal>>>,
}

fn status(code: u16, reason: &str) -> (u16, Value) {
    let body = json!({
        "apiVersion": "v1", "kind": "Status", "status": "Failure",
        "reason": reason, "code": code, "message": reason,
    });
    (code, body)
}

fn base64(raw: &str) -> Value {
    json!(k8s_openapi::ByteString(raw.as_bytes().to_vec()))
}

impl FakeCluster {
    pub fn provisioner(&self) -> K8sProvisioner {
        let cluster = self.clone();
        let service = tower::service_fn(move |req: Request<Body>| {
            let cluster = cluster.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = body.collect_bytes().await?;
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (code, reply) = cluster.handle(&parts.method, parts.uri.path(), body);
                Ok::<_, tower::BoxError>(
                    Response::builder()
                        .status(code)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&reply)?))?,
                )
            }
        });
        let mut config = K8sConfig::default();
        config
            .guest_images
            .insert("default".into(), "registry/guest:v1".into());
        config
            .guest_image_overlay_boots
            .insert("default".into(), true);
        let client = kube::Client::new(service, config.namespace.clone());
        K8sProvisioner::for_tests_with_client(config, client)
    }

    fn handle(&self, method: &Method, path: &str, mut body: Value) -> (u16, Value) {
        if let Some((refused, part, code)) = &*self.refusal.lock().unwrap()
            && refused == method
            && path.contains(part.as_str())
        {
            return status(*code, "Refused");
        }
        let mut objects = self.objects.lock().unwrap();
        if let Some(plain) = body
            .as_object_mut()
            .and_then(|body| body.remove("stringData"))
        {
            for (key, value) in plain.as_object().unwrap() {
                body["data"][key] = base64(value.as_str().unwrap());
            }
        }
        match *method {
            Method::POST => {
                let name = body["metadata"]["name"].as_str().unwrap();
                let key = format!("{path}/{name}");
                if objects.contains_key(&key) {
                    return status(409, "AlreadyExists");
                }
                body["metadata"]["resourceVersion"] = json!("1");
                body["metadata"]["uid"] = json!(uuid::Uuid::new_v4().to_string());
                objects.insert(key, body.clone());
                (201, body)
            }
            Method::PUT => {
                let Some(current) = objects.get(path) else {
                    return status(404, "NotFound");
                };
                let version = &current["metadata"]["resourceVersion"];
                if body["metadata"]["resourceVersion"] != *version {
                    return status(409, "Conflict");
                }
                let next: u64 = version.as_str().unwrap().parse().unwrap();
                body["metadata"]["resourceVersion"] = json!((next + 1).to_string());
                objects.insert(path.to_string(), body.clone());
                (200, body)
            }
            Method::DELETE => {
                let Some(object) = objects.get(path) else {
                    return status(404, "NotFound");
                };
                let expected = &body["preconditions"]["uid"];
                if !expected.is_null() && *expected != object["metadata"]["uid"] {
                    return status(409, "Conflict");
                }
                (200, objects.remove(path).unwrap())
            }
            _ => match objects.get(path) {
                Some(object) => (200, object.clone()),
                None => status(404, "NotFound"),
            },
        }
    }

    /// Answers matching requests with an error until told otherwise.
    pub fn refuse(&self, refusal: Option<(Method, &str, u16)>) {
        *self.refusal.lock().unwrap() =
            refusal.map(|(method, part, code)| (method, part.to_string(), code));
    }

    pub fn names(&self, part: &str) -> Vec<String> {
        let objects = self.objects.lock().unwrap();
        let names = objects.keys().filter_map(|path| path.rsplit('/').next());
        names
            .filter(|name| name.contains(part))
            .map(str::to_string)
            .collect()
    }

    pub fn secret_value(&self, name: &str, key: &str) -> Option<String> {
        let objects = self.objects.lock().unwrap();
        let (_, object) = objects
            .iter()
            .find(|(path, _)| path.ends_with(&format!("/secrets/{name}")))?;
        let raw: k8s_openapi::ByteString =
            serde_json::from_value(object["data"].get(key)?.clone()).unwrap();
        Some(String::from_utf8(raw.0).unwrap())
    }

    /// Changes the stored object whose path ends in `path`.
    pub fn edit(&self, path: &str, edit: impl FnOnce(&mut Value)) {
        let mut objects = self.objects.lock().unwrap();
        let (_, object) = objects
            .iter_mut()
            .find(|(key, _)| key.ends_with(path))
            .expect("object to edit");
        edit(object);
    }

    pub fn put_secret(&self, name: &str, data: &[(&str, &str)]) {
        let data: serde_json::Map<String, Value> = data
            .iter()
            .map(|(key, value)| (key.to_string(), base64(value)))
            .collect();
        self.objects.lock().unwrap().insert(
            format!("/api/v1/namespaces/kletka-vms/secrets/{name}"),
            json!({
                "apiVersion": "v1", "kind": "Secret", "data": data,
                "metadata": { "name": name, "resourceVersion": "1" },
            }),
        );
    }
}
