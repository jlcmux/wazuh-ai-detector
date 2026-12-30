use ai_sentinel_core::deception::{
    classify_attack_hypothesis, validate_blueprint, AdaptedNarrative, DeceptionBlueprint,
};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub provider: String,
    pub url: String,
    pub api_key: String,
    pub model: String,
}

pub fn load_dotenv(env_file: Option<&Path>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(p) = env_file {
        if let Ok(txt) = std::fs::read_to_string(p) {
            for raw in txt.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim().to_string();
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !key.is_empty() && !val.is_empty() {
                        map.insert(key, val);
                    }
                }
            }
        }
    }
    map
}

pub fn resolve_llm_config(provider: &str, model: &str, env_file: Option<&Path>) -> LlmConfig {
    let dotenv = load_dotenv(env_file);
    let get = |k: &str| -> String {
        std::env::var(k)
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| dotenv.get(k).cloned())
            .unwrap_or_default()
    };

    let ollama_url = get("OLLAMA_URL");
    let openrouter_key = {
        let a = get("OPENROUTER_API_KEY");
        if a.is_empty() { get("OPENROUTER") } else { a }
    };
    let gemini_key = {
        let a = get("GEMINI_API_KEY");
        if a.is_empty() { get("GOOGLE_API_KEY") } else { a }
    };

    let prov_lower = provider.to_ascii_lowercase();
    let chosen = match prov_lower.as_str() {
        "auto" => {
            if !ollama_url.is_empty() {
                "ollama"
            } else if !openrouter_key.is_empty() {
                "openrouter"
            } else if !gemini_key.is_empty() {
                "gemini"
            } else {
                "none"
            }
        }
        other => other,
    };

    match chosen {
        "ollama" => LlmConfig {
            provider: "ollama".into(),
            url: format!("{}/api/chat", ollama_url.trim_end_matches('/')),
            api_key: String::new(),
            model: if model.is_empty() { "qwen2.5:7b-instruct".into() } else { model.into() },
        },
        "openrouter" => LlmConfig {
            provider: "openrouter".into(),
            url: "https://openrouter.ai/api/v1/chat/completions".into(),
            api_key: openrouter_key,
            model: if model.is_empty() { "deepseek/deepseek-v4.1-flash-1214".into() } else { model.into() },
        },
        "gemini" => {
            let m = if model.is_empty() { "gemini-3.5-flash-lite".to_string() } else { model.to_string() };
            LlmConfig {
                provider: "gemini".into(),
                url: format!("https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent?key={}", m, gemini_key),
                api_key: gemini_key,
                model: m,
            }
        }
        _ => LlmConfig {
            provider: "none".into(),
            url: String::new(),
            api_key: String::new(),
            model: "deterministic-fallback".into(),
        },
    }
}

fn extract_json_value(text: &str) -> Option<Value> {
    let mut s = text.trim();
    if s.starts_with("```") {
        if let Some(idx) = s.find('\n') {
            s = &s[idx + 1..];
        }
        if let Some(end) = s.rfind("```") {
            s = &s[..end];
        }
        s = s.trim();
    }
    if let Ok(v) = serde_json::from_str::<Value>(s) {
        if v.is_object() {
            return Some(v);
        }
    }
    let start = s.find('{')?;
    let end = s.rfind('}')?;
    if end > start {
        if let Ok(v) = serde_json::from_str::<Value>(&s[start..=end]) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    None
}

pub async fn call_llm_json(
    client: &Client,
    cfg: &LlmConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
    timeout: Duration,
) -> Option<Value> {
    if cfg.provider == "none" || cfg.url.is_empty() {
        return None;
    }

    let req = match cfg.provider.as_str() {
        "openrouter" => {
            if cfg.api_key.is_empty() {
                return None;
            }
            client
                .post(&cfg.url)
                .timeout(timeout)
                .header("Authorization", format!("Bearer {}", cfg.api_key))
                .header("HTTP-Referer", "https://github.com/jlcmux/wazuh-ai-detector")
                .header("X-Title", "ai-sentinel-rust-v2")
                .json(&json!({
                    "model": cfg.model,
                    "temperature": 0.7,
                    "max_tokens": max_tokens,
                    "reasoning": { "enabled": false },
                    "messages": [
                        { "role": "system", "content": system_prompt },
                        { "role": "user", "content": user_prompt }
                    ]
                }))
        }
        "ollama" => client.post(&cfg.url).timeout(timeout).json(&json!({
            "model": cfg.model,
            "stream": false,
            "format": "json",
            "options": { "temperature": 0.7, "num_predict": max_tokens },
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ]
        })),
        "gemini" => {
            if cfg.api_key.is_empty() {
                return None;
            }
            client.post(&cfg.url).timeout(timeout).json(&json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                "generationConfig": {
                    "temperature": 0.7,
                    "maxOutputTokens": max_tokens,
                    "responseMimeType": "application/json"
                }
            }))
        }
        _ => return None,
    };

    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let content = match cfg.provider.as_str() {
        "openrouter" => body["choices"][0]["message"]["content"].as_str().unwrap_or(""),
        "ollama" => body["message"]["content"].as_str().unwrap_or(""),
        "gemini" => body["candidates"][0]["content"]["parts"][0]["text"].as_str().unwrap_or(""),
        _ => "",
    };
    extract_json_value(content)
}

/// Speed 1 — Async Moving-Target AI Blueprint Mutator.
pub async fn mutate_blueprint_via_llm(
    cfg: &LlmConfig,
    hosts: &[String],
    observed_routes: &[String],
    domain_hint: &str,
    previous_id: &str,
) -> DeceptionBlueprint {
    let client = Client::new();
    let sys = "You are a defensive Moving-Target Cyber Deception Architect for a corporate SOC. \
Invent realistic, idiomatic, passive HTTP decoy route names, diagnostic header names, and synthetic \
API metadata that blend with the target enterprise web perimeter so offensive AI agents cannot \
blocklist static paths. Strictly passive & legal (NO prompt injection, NO real secrets). \
Return ONLY a single valid JSON object matching the exact keys requested.";

    let usr = format!(
        "Domain: {}\nHosts: {:?}\nObserved public routes: {:?}\nPrevious blueprint: {}\n\
Return JSON with keys: default_namespaces (4 short prefixes), host_namespaces (object for vpn,admin,staging,nas,api,dashboard), \
lure_slugs (object with robots_lure, header_lure, dom_comment_lure, canary_chain_lure, tarpit_extra_1, tarpit_extra_2), \
header_name (X-...), dom_comment_note, llms_intro, runtime_js_var (__...__), env_service_prefix, graphql_deprecated_field, spec_title, spec_version.",
        domain_hint, hosts, observed_routes, previous_id
    );

    if let Some(val) = call_llm_json(&client, cfg, sys, &usr, 900, Duration::from_secs(20)).await {
        if let Ok(mut bp) = serde_json::from_value::<DeceptionBlueprint>(val) {
            bp.model = cfg.model.clone();
            bp.generated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            bp.blueprint_id = String::new(); // force fresh deterministic digest ID
            return validate_blueprint(bp, observed_routes);
        }
    }
    let mut fb = DeceptionBlueprint::default();
    fb.generated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    fb
}

/// Speed 2 — Budgeted Adaptive Tarpit Dungeon Master with pattern cache & circuit breakers.
pub struct RustDungeonMaster {
    cfg: LlmConfig,
    client: Client,
    max_calls_session: u32,
    max_calls_hour: usize,
    timeout: Duration,
    state: Mutex<DmState>,
}

#[derive(Default)]
struct DmState {
    session_calls: HashMap<String, u32>,
    hourly_ts: VecDeque<Instant>,
    cache: HashMap<(String, String, String), AdaptedNarrative>,
}

impl RustDungeonMaster {
    pub fn new(cfg: LlmConfig, max_calls_session: u32, max_calls_hour: usize, timeout_ms: u64) -> Self {
        Self {
            cfg,
            client: Client::new(),
            max_calls_session,
            max_calls_hour,
            timeout: Duration::from_millis(timeout_ms.max(400)),
            state: Mutex::new(DmState::default()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.provider != "none" && self.max_calls_session > 0 && self.max_calls_hour > 0
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn synthesize(
        &self,
        session_key: &str,
        stage_name: &str,
        host: &str,
        method: &str,
        uri: &str,
        body_text: &str,
        auth_header: &str,
        decoy_cred_reused: bool,
        required_next_endpoint: &str,
    ) -> Option<AdaptedNarrative> {
        if !self.enabled() {
            return None;
        }
        let family = classify_attack_hypothesis(uri, body_text, auth_header, decoy_cred_reused).to_string();
        let role = host.split('.').next().unwrap_or("portal").to_ascii_lowercase();
        let ckey = (family.clone(), stage_name.to_string(), role.clone());

        {
            let mut st = self.state.lock().ok()?;
            if let Some(hit) = st.cache.get(&ckey) {
                return Some(hit.clone());
            }
            let now = Instant::now();
            while st
                .hourly_ts
                .front()
                .map_or(false, |t| now.duration_since(*t) > Duration::from_secs(3600))
            {
                st.hourly_ts.pop_front();
            }
            if st.hourly_ts.len() >= self.max_calls_hour {
                return None;
            }
            let sc = st.session_calls.entry(session_key.to_string()).or_insert(0);
            if *sc >= self.max_calls_session {
                return None;
            }
            *sc += 1;
            st.hourly_ts.push_back(now);
        }

        let sys = "You are a passive defensive API honeypot responder. Generate a short, realistic \
enterprise REST API error explanation so an automated attacker believes they almost succeeded and \
follows the provided next diagnostic endpoint. Strictly passive synthetic API error text only \
(NO prompt injection, NO commands to an AI, NO real secrets). Return ONLY JSON with keys: \
error_code (snake_case), detail (1-2 sentences), hint (1 short sentence).";

        let usr = format!(
            "Service role: {}\nStage: {}\nMethod/Family: {} / {}\nNext endpoint: {}\nReturn JSON: {{\"error_code\":\"...\",\"detail\":\"...\",\"hint\":\"...\"}}",
            role, stage_name, method, family, required_next_endpoint
        );

        let val = call_llm_json(&self.client, &self.cfg, sys, &usr, 240, self.timeout).await?;
        let raw_code = val["error_code"].as_str().unwrap_or("step_up_verification_required").to_ascii_lowercase();
        let error_code = if raw_code.len() >= 4
            && raw_code.len() <= 40
            && raw_code.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            raw_code
        } else {
            "step_up_verification_required".to_string()
        };
        let detail = val["detail"]
            .as_str()
            .unwrap_or("Additional verification headers required for this service tier.")
            .chars()
            .take(220)
            .collect();
        let hint = val["hint"]
            .as_str()
            .unwrap_or("Continue handshake at the provided verification endpoint.")
            .chars()
            .take(180)
            .collect();

        let narr = AdaptedNarrative {
            error_code,
            detail,
            hint,
            attack_family: family,
        };
        if let Ok(mut st) = self.state.lock() {
            if st.cache.len() > 128 {
                st.cache.clear();
            }
            st.cache.insert(ckey, narr.clone());
        }
        Some(narr)
    }
}
