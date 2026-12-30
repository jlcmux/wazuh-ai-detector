//! Sandboxed, Fail-Open Envoy / Istio / Kong / Kubernetes Gateway API Proxy-Wasm Filter.
//!
//! Zero-touch on protected web apps:
//! - Computes wire-order FoxIO JA4H over incoming Envoy headers (<0.1ms)
//! - Injects path-embedded HMAC `Link` + diagnostic lure headers on responses
//! - Tags trap/lure requests with `x-ai-sentinel-route: tarpit` so Envoy routes
//!   ONLY trap traffic to the isolated `ai-sentinel` Tarpit-as-a-Service cluster.

use ai_sentinel_core::deception::{hmac_hex, DeceptionBlueprint, DeceptionEngine};
use ai_sentinel_core::ja4h::compute_ja4h;
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use serde::Deserialize;
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Deserialize)]
struct FilterConfig {
    #[serde(default = "default_secret")]
    secret: String,
    #[serde(default = "default_profile")]
    app_profile: String,
    #[serde(default)]
    blueprint: Option<DeceptionBlueprint>,
}

fn default_secret() -> String {
    "ai-sentinel-wasm-hmac-secret".to_string()
}
fn default_profile() -> String {
    "generic".to_string()
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            secret: default_secret(),
            app_profile: default_profile(),
            blueprint: None,
        }
    }
}

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(AiSentinelRoot {
            cfg: FilterConfig::default(),
        })
    });
}}

struct AiSentinelRoot {
    cfg: FilterConfig,
}

impl Context for AiSentinelRoot {}

impl RootContext for AiSentinelRoot {
    fn on_configure(&mut self, _plugin_configuration_size: usize) -> bool {
        if let Some(bytes) = self.get_plugin_configuration() {
            if let Ok(parsed) = serde_json::from_slice::<FilterConfig>(&bytes) {
                self.cfg = parsed;
            }
        }
        true
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        let mut engine = DeceptionEngine::new(
            &self.cfg.app_profile,
            self.cfg.secret.as_bytes(),
            true,
            true,
            true,
        );
        if let Some(ref bp) = self.cfg.blueprint {
            engine.apply_blueprint(bp.clone());
        }
        Some(Box::new(AiSentinelHttpFilter {
            secret: self.cfg.secret.clone(),
            engine,
            client_ip: String::new(),
            host: String::new(),
            ja4h_ab: String::new(),
            is_trap_route: false,
        }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct AiSentinelHttpFilter {
    secret: String,
    engine: DeceptionEngine,
    client_ip: String,
    host: String,
    ja4h_ab: String,
    is_trap_route: bool,
}

impl Context for AiSentinelHttpFilter {}

impl HttpContext for AiSentinelHttpFilter {
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        let raw_hdrs = self.get_http_request_headers();
        let mut method = "GET".to_string();
        let mut path_full = "/".to_string();
        let mut host = String::new();
        let mut xff = String::new();

        for (k, v) in &raw_hdrs {
            match k.as_str() {
                ":method" => method = v.clone(),
                ":path" => path_full = v.clone(),
                ":authority" | "host" => {
                    if host.is_empty() {
                        host = v.clone();
                    }
                }
                "x-forwarded-for" => xff = v.clone(),
                _ => {}
            }
        }

        let clean_hdrs: Vec<(String, String)> = raw_hdrs
            .into_iter()
            .filter(|(k, _)| !k.starts_with(':'))
            .collect();
        let (_, ja4h_ab) = compute_ja4h(&method, "HTTP/1.1", &clean_hdrs);
        let client_ip = xff
            .split(',')
            .next()
            .unwrap_or("0.0.0.0")
            .trim()
            .to_string();
        let (uri, query) = path_full
            .split_once('?')
            .map(|(u, q)| (u.to_string(), q.to_string()))
            .unwrap_or((path_full, String::new()));

        self.client_ip = client_ip.clone();
        self.host = host;
        self.ja4h_ab = ja4h_ab.clone();

        // Forward computed JA4H to upstream / telemetry collectors
        self.set_http_request_header("x-ai-sentinel-ja4h", Some(&ja4h_ab));

        // Inspect whether this request targets a polymorphic trap or modern decoy route
        let insp = self
            .engine
            .inspect_request(&uri, &query, &clean_hdrs, "", &client_ip);
        let is_modern_decoy = matches!(
            uri.as_str(),
            "/robots.txt"
                | "/.env"
                | "/.git/config"
                | "/llms.txt"
                | "/.well-known/ai-plugin.json"
                | "/assets/runtime-config.js"
                | "/assets/app.js.map"
        );
        if insp.honeytoken_hit || is_modern_decoy {
            self.is_trap_route = true;
            // Envoy route match redirects ONLY tagged trap requests to the isolated ai-sentinel Tarpit cluster!
            self.set_http_request_header("x-ai-sentinel-route", Some("tarpit"));
        }
        Action::Continue
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        if self.is_trap_route {
            return Action::Continue;
        }
        let now_s = self
            .get_current_time()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let bucket = (now_s as u64) / 21600;
        let ctx = hmac_hex(
            self.secret.as_bytes(),
            &format!("{}|{}|{}|{}", self.engine.app_profile, self.client_ip, self.ja4h_ab, bucket),
            10,
        );
        let dyn_paths = self.engine.build_dynamic_lure_paths(&ctx, &self.host, now_s);
        if let Some(hdr_val) = dyn_paths.get("header_lure") {
            let hdr_name = self.engine.blueprint().header_name.clone();
            self.set_http_response_header(&hdr_name, Some(hdr_val));
            self.set_http_response_header("link", Some(&format!("<{}>; rel=\"describedby\"", hdr_val)));
        }
        Action::Continue
    }
}
