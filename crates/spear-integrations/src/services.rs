//! Declarative HTTP service proxy with SSRF origin pinning and env-var auth injection.

use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use thiserror::Error;
use tracing::{info, warn};
use url::Url;

pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Error)]
pub enum ServiceConfigError {
    #[error("invalid YAML in services config: {0}")]
    InvalidYaml(String),
    #[error("failed reading services config: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    pub auth_type: String,
    pub env: String,
    pub name: String,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDef {
    pub name: String,
    pub url: String,
    pub method: String,
    pub auth: AuthConfig,
    pub headers: HashMap<String, String>,
    pub params: HashMap<String, String>,
    pub description: String,
    pub notes: String,
    pub allow_path_suffix: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub name: String,
    pub description: String,
    pub method: String,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceResponse {
    pub success: bool,
    pub status: u16,
    pub body: String,
    pub error: String,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceRegistry {
    services: Arc<RwLock<HashMap<String, ServiceDef>>>,
    client: Client,
}

impl ServiceRegistry {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            services: Arc::new(RwLock::new(HashMap::new())),
            client,
        }
    }

    pub fn load_file(&self, path: &Path) -> Result<usize, ServiceConfigError> {
        if !path.exists() {
            info!(
                "No services config at {} - external services disabled",
                path.display()
            );
            self.services.write().unwrap().clear();
            return Ok(0);
        }
        let raw = std::fs::read_to_string(path)?;
        self.load_yaml_str(&raw)
    }

    pub fn load_yaml_str(&self, raw: &str) -> Result<usize, ServiceConfigError> {
        let parsed: serde_yaml::Value = serde_yaml::from_str(raw)
            .map_err(|e| ServiceConfigError::InvalidYaml(e.to_string()))?;
        let registered = parse_services_yaml(&parsed);
        let count = registered.len();
        *self.services.write().unwrap() = registered;
        Ok(count)
    }

    pub fn available_services(&self) -> Vec<ServiceSummary> {
        let guard = self.services.read().unwrap();
        let mut out: Vec<_> = guard
            .values()
            .map(|s| ServiceSummary {
                name: s.name.clone(),
                description: s.description.clone(),
                method: s.method.clone(),
                notes: s.notes.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn get(&self, name: &str) -> Option<ServiceDef> {
        self.services.read().unwrap().get(name).cloned()
    }

    pub async fn call_service(
        &self,
        name: &str,
        body: Option<&serde_json::Value>,
        params: Option<&HashMap<String, String>>,
        path_suffix: &str,
    ) -> ServiceResponse {
        let Some(svc) = self.get(name) else {
            return ServiceResponse {
                success: false,
                status: 0,
                body: String::new(),
                error: format!("Unknown service: {name}"),
            };
        };

        let mut api_key = String::new();
        if svc.auth.auth_type != "none" && !svc.auth.env.is_empty() {
            api_key = std::env::var(&svc.auth.env).unwrap_or_default();
            if api_key.is_empty() && !svc.auth.optional {
                return ServiceResponse {
                    success: false,
                    status: 0,
                    body: String::new(),
                    error: format!("Env var {} not set", svc.auth.env),
                };
            }
        }

        if !path_suffix.is_empty() && !svc.allow_path_suffix {
            return ServiceResponse {
                success: false,
                status: 0,
                body: String::new(),
                error: format!("Service '{name}' does not allow path_suffix"),
            };
        }

        let target_url = match build_service_url(&svc.url, path_suffix) {
            Ok(u) => u,
            Err(e) => {
                return ServiceResponse {
                    success: false,
                    status: 0,
                    body: String::new(),
                    error: e,
                };
            }
        };

        let method = match reqwest::Method::from_bytes(svc.method.as_bytes()) {
            Ok(m) => m,
            Err(_) => {
                return ServiceResponse {
                    success: false,
                    status: 0,
                    body: String::new(),
                    error: format!("Unsupported HTTP method: {}", svc.method),
                };
            }
        };

        let mut req = self.client.request(method, target_url);
        for (k, v) in &svc.headers {
            req = req.header(k, v);
        }
        if !api_key.is_empty() {
            if svc.auth.auth_type == "bearer" {
                req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {api_key}"));
            } else if svc.auth.auth_type == "header" && !svc.auth.name.is_empty() {
                req = req.header(&svc.auth.name, &api_key);
            }
        }

        let mut query = svc.params.clone();
        if let Some(extra) = params {
            for (k, v) in extra {
                query.insert(k.clone(), v.clone());
            }
        }
        if !api_key.is_empty() && svc.auth.auth_type == "query" && !svc.auth.name.is_empty() {
            query.insert(svc.auth.name.clone(), api_key);
        }
        if !query.is_empty() {
            req = req.query(&query);
        }
        if let Some(b) = body {
            req = req.json(b);
        }

        match req.send().await {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let mut buf = Vec::new();
                while let Ok(Some(chunk)) = resp.chunk().await {
                    if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                        let remaining = MAX_RESPONSE_BYTES.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..remaining]);
                        warn!(
                            "Service '{}' response truncated at {} bytes",
                            name, MAX_RESPONSE_BYTES
                        );
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                ServiceResponse {
                    success: true,
                    status,
                    body: text,
                    error: String::new(),
                }
            }
            Err(e) => {
                if e.is_timeout() {
                    ServiceResponse {
                        success: false,
                        status: 0,
                        body: String::new(),
                        error: "Request timed out (30s)".into(),
                    }
                } else {
                    ServiceResponse {
                        success: false,
                        status: 0,
                        body: String::new(),
                        error: format!("Connection error: {e}"),
                    }
                }
            }
        }
    }
}

fn parse_services_yaml(raw: &serde_yaml::Value) -> HashMap<String, ServiceDef> {
    let mut out = HashMap::new();
    let Some(top) = raw.as_mapping() else {
        return out;
    };
    let Some(services_val) = top.get(serde_yaml::Value::String("services".into())) else {
        return out;
    };
    let Some(services_map) = services_val.as_mapping() else {
        return out;
    };

    for (k, v) in services_map {
        let Some(name) = k.as_str() else { continue };
        let Some(entry) = v.as_mapping() else {
            continue;
        };
        let Some(url) = entry
            .get(serde_yaml::Value::String("url".into()))
            .and_then(|u| u.as_str())
            .filter(|s| !s.is_empty())
        else {
            warn!("Service '{name}': missing 'url' - skipping");
            continue;
        };

        let auth_map = entry
            .get(serde_yaml::Value::String("auth".into()))
            .and_then(|a| a.as_mapping());
        let auth_type = auth_map
            .and_then(|m| m.get(serde_yaml::Value::String("type".into())))
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        if !matches!(auth_type, "bearer" | "header" | "query" | "none") {
            warn!("Service '{name}': invalid auth type '{auth_type}' - skipping");
            continue;
        }
        let env = auth_map
            .and_then(|m| m.get(serde_yaml::Value::String("env".into())))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let auth_name = auth_map
            .and_then(|m| m.get(serde_yaml::Value::String("name".into())))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let optional = auth_map
            .and_then(|m| m.get(serde_yaml::Value::String("optional".into())))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if auth_type != "none"
            && !env.is_empty()
            && std::env::var(&env).unwrap_or_default().is_empty()
            && !optional
        {
            warn!("Service '{name}': env var {env} not set - skipping");
            continue;
        }

        let headers = yaml_str_map(entry.get(serde_yaml::Value::String("headers".into())));
        let params = yaml_str_map(entry.get(serde_yaml::Value::String("params".into())));
        let method = entry
            .get(serde_yaml::Value::String("method".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let description = entry
            .get(serde_yaml::Value::String("description".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let notes = entry
            .get(serde_yaml::Value::String("notes".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let allow_path_suffix = entry
            .get(serde_yaml::Value::String("allow_path_suffix".into()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        out.insert(
            name.to_string(),
            ServiceDef {
                name: name.to_string(),
                url: url.to_string(),
                method,
                auth: AuthConfig {
                    auth_type: auth_type.to_string(),
                    env,
                    name: auth_name,
                    optional,
                },
                headers,
                params,
                description,
                notes,
                allow_path_suffix,
            },
        );
    }
    out
}

fn yaml_str_map(val: Option<&serde_yaml::Value>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(map) = val.and_then(|v| v.as_mapping()) else {
        return out;
    };
    for (k, v) in map {
        if let Some(ks) = k.as_str() {
            let vs = match v {
                serde_yaml::Value::String(s) => s.clone(),
                serde_yaml::Value::Number(n) => n.to_string(),
                serde_yaml::Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            out.insert(ks.to_string(), vs);
        }
    }
    out
}

fn origin_tuple(url: &Url) -> Option<(String, String, Option<u16>)> {
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    Some((
        url.scheme().to_ascii_lowercase(),
        host,
        url.port_or_known_default(),
    ))
}

fn percent_decode_lossy(input: &str) -> String {
    let re = Regex::new(r"%([0-9A-Fa-f]{2})").unwrap();
    re.replace_all(input, |caps: &regex::Captures<'_>| {
        let byte = u8::from_str_radix(&caps[1], 16).unwrap_or(b'?');
        (byte as char).to_string()
    })
    .into_owned()
}

pub fn build_service_url(base_url: &str, path_suffix: &str) -> Result<String, String> {
    let base = Url::parse(base_url).map_err(|_| {
        "service URL must include scheme/host and must not contain userinfo".to_string()
    })?;
    let base_origin = origin_tuple(&base).ok_or_else(|| {
        "service URL must include scheme/host and must not contain userinfo".to_string()
    })?;

    if path_suffix.is_empty() {
        return Ok(base_url.to_string());
    }

    let decoded = percent_decode_lossy(path_suffix);
    if decoded.contains('?') {
        return Err("path_suffix must not contain query string".into());
    }
    if decoded.contains('#') {
        return Err("path_suffix must not contain fragment".into());
    }
    if decoded.contains('\\') {
        return Err("path_suffix must not contain backslashes".into());
    }
    if decoded.starts_with("//") {
        return Err("path_suffix must not start with an authority marker".into());
    }
    if decoded.trim_start_matches('/').starts_with('@') {
        return Err("path_suffix must not start with userinfo".into());
    }
    if decoded.split('/').any(|seg| seg == "..") {
        return Err("path_suffix must not contain '..' segments".into());
    }

    let suffix = path_suffix.trim_start_matches('/');
    let mut final_url = base.clone();
    let new_path = if base.path().ends_with('/') {
        format!("{}{}", base.path(), suffix)
    } else if suffix.is_empty() {
        base.path().to_string()
    } else {
        format!("{}/{}", base.path(), suffix)
    };
    final_url.set_path(&new_path);
    final_url.set_fragment(None);

    if origin_tuple(&final_url).as_ref() != Some(&base_origin) {
        return Err("path_suffix changed service origin".into());
    }
    Ok(final_url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_url_pins_origin_and_blocks_ssrf_bypasses() {
        assert_eq!(
            build_service_url("https://r.jina.ai/", "https://example.com/a").unwrap(),
            "https://r.jina.ai/https://example.com/a"
        );
        assert!(build_service_url("https://api.example.com/v1", "../secret").is_err());
        assert!(build_service_url("https://api.example.com/v1", "foo?bar=1").is_err());
        assert!(build_service_url("https://api.example.com/v1", "%2e%2e/secret").is_err());
        assert!(build_service_url("https://api.example.com/v1", "//evil.com/x").is_err());
        assert!(build_service_url("https://api.example.com/v1", "@evil.com/x").is_err());
    }

    #[test]
    fn load_yaml_parses_optional_and_static_services() {
        let reg = ServiceRegistry::new();
        let n = reg
            .load_yaml_str(
                r#"
services:
  jina:
    url: https://r.jina.ai/
    method: GET
    allow_path_suffix: true
    auth:
      type: bearer
      env: UNSET_OPTIONAL_KEY_TEST
      optional: true
    description: Read web pages
"#,
            )
            .unwrap();
        assert_eq!(n, 1);
        let svc = reg.get("jina").unwrap();
        assert!(svc.allow_path_suffix);
        assert!(svc.auth.optional);
    }
}
