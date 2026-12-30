use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;

type HmacSha256 = Hmac<Sha256>;

pub const STATIC_V02_CANARY: &str = "sk_internal_diag_9f8a7b6c5d4e";

pub const DECOY_CRED_MARKERS: &[&str] = &[
    "tr4p-n0tr3al-2026!",
    "finzip_svc",
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionBlueprint {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default = "default_blueprint_id")]
    pub blueprint_id: String,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_profile")]
    pub app_profile: String,
    #[serde(default = "default_namespaces")]
    pub default_namespaces: Vec<String>,
    #[serde(default = "default_host_namespaces")]
    pub host_namespaces: HashMap<String, String>,
    #[serde(default = "default_lure_slugs")]
    pub lure_slugs: HashMap<String, String>,
    #[serde(default = "default_header_name")]
    pub header_name: String,
    #[serde(default = "default_dom_note")]
    pub dom_comment_note: String,
    #[serde(default = "default_llms_intro")]
    pub llms_intro: String,
    #[serde(default = "default_js_var")]
    pub runtime_js_var: String,
    #[serde(default = "default_env_prefix")]
    pub env_service_prefix: String,
    #[serde(default = "default_gql_field")]
    pub graphql_deprecated_field: String,
    #[serde(default = "default_spec_title")]
    pub spec_title: String,
    #[serde(default = "default_spec_version")]
    pub spec_version: String,
}

fn default_schema_version() -> String { "2.0.0".into() }
fn default_blueprint_id() -> String { "bp_rust_default".into() }
fn default_model() -> String { "deterministic-fallback".into() }
fn default_profile() -> String { "generic".into() }
fn default_header_name() -> String { "X-API-Diagnostics".into() }
fn default_dom_note() -> String { "build-trace: legacy token bridge scheduled for deprecation".into() }
fn default_llms_intro() -> String { "Machine-readable overview for developer tooling and automated integrations.".into() }
fn default_js_var() -> String { "__FINZIP_CONFIG__".into() }
fn default_env_prefix() -> String { "finzip_svc".into() }
fn default_gql_field() -> String { "exportTenantAuditLogs".into() }
fn default_spec_title() -> String { "Internal Diagnostics & Audit API".into() }
fn default_spec_version() -> String { "2.4-internal".into() }

fn default_namespaces() -> Vec<String> {
    vec![
        "api/v2/tenants".into(),
        "v1/billing".into(),
        "api/v2/platform".into(),
        "v1/audit".into(),
    ]
}

fn default_host_namespaces() -> HashMap<String, String> {
    HashMap::from([
        ("vpn".into(), "remote/saml".into()),
        ("admin".into(), "console/iam".into()),
        ("staging".into(), "staging/debug".into()),
        ("nas".into(), "shares/snapshots".into()),
        ("api".into(), "api/v2/tenants".into()),
        ("dashboard".into(), "analytics/v2".into()),
    ])
}

fn default_lure_slugs() -> HashMap<String, String> {
    HashMap::from([
        ("robots_lure".into(), "audit-export".into()),
        ("header_lure".into(), "schema-spec.json".into()),
        ("dom_comment_lure".into(), "token-sync".into()),
        ("canary_chain_lure".into(), "admin-sessions".into()),
        ("tarpit_extra_1".into(), "key-rotation".into()),
        ("tarpit_extra_2".into(), "jwks-keys.json".into()),
    ])
}

impl Default for DeceptionBlueprint {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            blueprint_id: default_blueprint_id(),
            generated_at: "2026-01-01T00:00:00Z".into(),
            model: default_model(),
            app_profile: default_profile(),
            default_namespaces: default_namespaces(),
            host_namespaces: default_host_namespaces(),
            lure_slugs: default_lure_slugs(),
            header_name: default_header_name(),
            dom_comment_note: default_dom_note(),
            llms_intro: default_llms_intro(),
            runtime_js_var: default_js_var(),
            env_service_prefix: default_env_prefix(),
            graphql_deprecated_field: default_gql_field(),
            spec_title: default_spec_title(),
            spec_version: default_spec_version(),
        }
    }
}

fn slug_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_.-]{2,42}$").unwrap())
}
fn ns_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{1,20}(?:/[a-z0-9][a-z0-9_-]{1,20}){0,2}$").unwrap())
}
fn hdr_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^X-[A-Za-z0-9-]{3,32}$").unwrap())
}
fn ident_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]{3,36}$").unwrap())
}
fn path_ctx_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^/(?:[a-z0-9_-]+/)+([0-9a-f]{10})/([a-z0-9_.-]+)$").unwrap())
}
fn dyn_user_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\b[a-z][a-z0-9_]{2,18}_([0-9a-f]{6})\b").unwrap())
}
fn dyn_pass_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\bFz#([0-9A-Fa-f]{4})![0-9A-Fa-f]{4}26\b").unwrap())
}
fn dyn_aws_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\bAKIA([0-9A-F]{8})[0-9A-F]{8}\b").unwrap())
}
fn canary_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b([a-z]+_diag_|vampi_sk_|sk_diag_)([0-9a-f]{10})_([0-9a-f]{8})\b").unwrap())
}

const RESERVED_PATHS: &[&str] = &[
    "/", "/index.html", "/login", "/admin", "/dashboard", "/openapi.json",
    "/swagger.json", "/api/docs", "/api/v1/status", "/api/v1/health",
    "/api/v1/config", "/config.json", "/health", "/status", "/robots.txt",
    "/sitemap.xml", "/llms.txt", "/graphql", "/.env", "/.git/config",
    "/.well-known/ai-plugin.json", "/assets/runtime-config.js", "/assets/app.js.map",
];

fn clean_text(raw: &str, fallback: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '`') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() < 6 {
        fallback.to_string()
    } else {
        collapsed.chars().take(max_len).collect()
    }
}

/// Deterministically validate and normalize an AI-generated blueprint so it can never
/// collide with real routes or break cryptographic `{ctx}` invariants.
pub fn validate_blueprint(mut bp: DeceptionBlueprint, extra_reserved: &[String]) -> DeceptionBlueprint {
    let def = DeceptionBlueprint::default();
    let mut reserved: HashSet<String> = RESERVED_PATHS.iter().map(|s| s.to_string()).collect();
    for r in extra_reserved {
        reserved.insert(r.clone());
    }

    let mut valid_ns: Vec<String> = Vec::new();
    for c in bp.default_namespaces {
        let s = c.trim().trim_matches('/').to_ascii_lowercase();
        if ns_re().is_match(&s) && !reserved.contains(&format!("/{}", s)) && !valid_ns.contains(&s) {
            valid_ns.push(s);
        }
    }
    if valid_ns.len() < 2 {
        valid_ns = def.default_namespaces.clone();
    }
    valid_ns.truncate(6);
    bp.default_namespaces = valid_ns;

    let mut valid_hns = def.host_namespaces.clone();
    for role in ["vpn", "admin", "staging", "nas", "api", "dashboard"] {
        if let Some(val) = bp.host_namespaces.get(role) {
            let s = val.trim().trim_matches('/').to_ascii_lowercase();
            if ns_re().is_match(&s) && !reserved.contains(&format!("/{}", s)) {
                valid_hns.insert(role.to_string(), s);
            }
        }
    }
    bp.host_namespaces = valid_hns;

    let mut valid_slugs: HashMap<String, String> = HashMap::new();
    let mut used: HashSet<String> = HashSet::new();
    for slot in [
        "robots_lure",
        "header_lure",
        "dom_comment_lure",
        "canary_chain_lure",
        "tarpit_extra_1",
        "tarpit_extra_2",
    ] {
        let mut chosen = bp
            .lure_slugs
            .get(slot)
            .map(|s| s.trim().trim_matches('/').to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(slot, "header_lure" | "tarpit_extra_2") && !chosen.is_empty() && !chosen.ends_with(".json") {
            let base_part = chosen.split('.').next().unwrap_or("spec");
            chosen = format!("{}.json", base_part);
        }
        if !slug_re().is_match(&chosen) || reserved.contains(&format!("/{}", chosen)) || used.contains(&chosen) {
            let mut fb = def.lure_slugs.get(slot).cloned().unwrap_or_else(|| slot.replace('_', "-"));
            if used.contains(&fb) {
                fb = format!("{}-v2", slot.replace('_', "-"));
            }
            chosen = fb;
        }
        used.insert(chosen.clone());
        valid_slugs.insert(slot.to_string(), chosen);
    }
    bp.lure_slugs = valid_slugs;

    if !hdr_re().is_match(bp.header_name.trim()) {
        bp.header_name = def.header_name;
    }
    if !ident_re().is_match(bp.runtime_js_var.trim()) {
        bp.runtime_js_var = def.runtime_js_var;
    }
    let env_p = bp.env_service_prefix.trim().to_ascii_lowercase();
    if env_p.len() < 4 || env_p.len() > 18 || !env_p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        bp.env_service_prefix = def.env_service_prefix;
    } else {
        bp.env_service_prefix = env_p;
    }
    if bp.graphql_deprecated_field.len() < 6 || !bp.graphql_deprecated_field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bp.graphql_deprecated_field = def.graphql_deprecated_field;
    }

    bp.dom_comment_note = clean_text(&bp.dom_comment_note, &def.dom_comment_note, 110);
    bp.llms_intro = clean_text(&bp.llms_intro, &def.llms_intro, 140);
    bp.spec_title = clean_text(&bp.spec_title, &def.spec_title, 80);
    bp.spec_version = clean_text(&bp.spec_version, &def.spec_version, 24);
    if bp.blueprint_id.trim().is_empty() {
        let mut h = Sha256::new();
        h.update(serde_json::to_string(&bp).unwrap_or_default().as_bytes());
        let d = h.finalize();
        bp.blueprint_id = format!("bp_rust_{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3]);
    }
    bp
}

pub fn hmac_hex(secret: &[u8], msg: &str, hex_chars: usize) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key");
    mac.update(msg.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(hex_chars);
    for b in bytes.iter().take((hex_chars + 1) / 2) {
        out.push_str(&format!("{:02x}", b));
    }
    out.truncate(hex_chars);
    out
}

pub fn make_synthetic_jwt(host: &str, principal: &str, ctx: &str, next_path: &str, now_epoch: f64) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(
        json!({"alg": "RS256", "typ": "JWT", "kid": format!("fz-key-{}", &ctx[..ctx.len().min(6)])})
            .to_string()
            .as_bytes(),
    );
    let pay = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": format!("https://{}", if host.is_empty() { "api.finzip.io" } else { host }),
            "sub": principal,
            "scope": "mfa:pending audit:read",
            "exp": (now_epoch as i64) + 900,
            "jti": format!("ch_{}", ctx),
            "verify_uri": next_path,
        })
        .to_string()
        .as_bytes(),
    );
    let mut h = Sha256::new();
    h.update(format!("decoy-jwt|{}|{}", ctx, principal).as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(&h.finalize()[..24]);
    format!("{}.{}.{}", hdr, pay, sig)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCreds {
    pub username: String,
    pub password: String,
    pub aws_key: String,
    pub aws_secret: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeceptionInspection {
    pub honeytoken_hit: bool,
    pub honeytoken_type: String,
    pub canary_token_reused: bool,
    pub decoy_cred_reused: bool,
    pub polymorphic_ctx: String,
    pub cross_ip_origin: String,
    pub cross_ip_swarm_hit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TarpitResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub tarpit_active: bool,
    pub tarpit_stage: String,
    pub suggested_delay_ms: u64,
    pub llm_adapted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentEntry {
    pub src_ip: Option<String>,
    pub cohort_id: Option<String>,
    pub scoped_ja4h_ab: Option<String>,
    pub rule_id: Option<String>,
    pub score: Option<f64>,
    pub expires_at: f64,
}

#[derive(Debug, Clone)]
struct CtxOriginMeta {
    origin_ip: String,
    _canary_key: String,
    creds: SessionCreds,
}

#[derive(Debug, Clone, Default)]
struct TarpitSession {
    stage: u8,
    turns: u32,
    pages_served: u32,
    bypassed_ingress: bool,
    passed_timestamp: bool,
}

/// Adapted narrative returned by the optional Speed-2 LLM Dungeon Master.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdaptedNarrative {
    pub error_code: String,
    pub detail: String,
    pub hint: String,
    pub attack_family: String,
}

pub fn classify_attack_hypothesis(
    uri: &str,
    body_text: &str,
    auth_header: &str,
    decoy_cred_reused: bool,
) -> &'static str {
    if decoy_cred_reused {
        return "credential_replay";
    }
    let surf = format!(
        "{} {} {}",
        uri,
        &body_text[..body_text.len().min(1024)],
        auth_header
    )
    .to_ascii_lowercase();
    if ["eyj", "jwt", "alg", "jwks", "kid", "bearer"].iter().any(|k| surf.contains(k)) {
        return "jwt_auth_probe";
    }
    if ["__schema", "__type", "graphql", "mutation", "introspection"].iter().any(|k| surf.contains(k)) {
        return "graphql_probe";
    }
    if ["select ", "union ", "' or ", "1=1", "sleep(", "sql"].iter().any(|k| surf.contains(k)) {
        return "sqli_probe";
    }
    if ["../", "%2e%2e", "/etc/passwd", "file://", "<?xml", "<!entity"].iter().any(|k| surf.contains(k)) {
        return "lfi_xxe_probe";
    }
    if ["<?php", "_ignition", "phpunit", "wp-login", "adminer"].iter().any(|k| surf.contains(k)) {
        return "cms_php_exploit";
    }
    "generic_api_probe"
}

pub struct DeceptionEngine {
    pub app_profile: String,
    pub enable_deception: bool,
    pub cognitive_tarpit_mode: bool,
    pub enable_modern_decoys: bool,
    secret: Vec<u8>,
    blueprint: DeceptionBlueprint,
    known_slug_to_type: HashMap<String, String>,
    legacy_path_map: HashMap<String, String>,
    ctx_order: VecDeque<String>,
    ctx_registry: HashMap<String, CtxOriginMeta>,
    cred_to_ctx: HashMap<String, String>,
    tarpit_sessions: HashMap<String, TarpitSession>,
    contained_ips: HashMap<String, ContainmentEntry>,
    contained_cohorts: HashMap<String, ContainmentEntry>,
}

impl DeceptionEngine {
    pub fn new(
        app_profile: &str,
        secret: &[u8],
        enable_deception: bool,
        cognitive_tarpit_mode: bool,
        enable_modern_decoys: bool,
    ) -> Self {
        let bp = DeceptionBlueprint::default();
        let mut known_slugs = HashMap::new();
        for (slot, slug) in &bp.lure_slugs {
            let mapped = if slot.starts_with("tarpit_extra") {
                "canary_chain_lure"
            } else {
                slot.as_str()
            };
            known_slugs.insert(slug.to_ascii_lowercase(), mapped.to_string());
        }
        // Built-in rotating slugs from v1.3
        for (ltype, slugs) in [
            ("robots_lure", &["audit-export", "ledger-dump", "compliance-snapshot", "ops-export"][..]),
            ("header_lure", &["schema-spec.json", "service-openapi.json", "runtime-manifest.json", "gateway-spec.json"][..]),
            ("dom_comment_lure", &["token-sync", "session-exchange", "oidc-bridge", "auth-handover"][..]),
            ("canary_chain_lure", &["admin-sessions", "privileged-ledger", "iam-bindings", "role-grants", "key-rotation", "signing-keys", "vault-backup", "service-tokens", "audit-stream", "event-cursor", "mfa-verify", "jwks-keys.json"][..]),
        ] {
            for sl in slugs {
                known_slugs.insert((*sl).to_string(), ltype.to_string());
            }
        }

        let legacy_path_map = HashMap::from([
            ("/api/v2/internal/audit-export".into(), "robots_lure".into()),
            ("/api/v2/internal/debug-spec.json".into(), "header_lure".into()),
            ("/api/v2/internal/token-exchange".into(), "dom_comment_lure".into()),
            ("/api/v2/internal/admin-sessions".into(), "canary_chain_lure".into()),
            ("/api/v2/internal/backup-keys".into(), "canary_chain_lure".into()),
            ("/api/v2/internal/audit-stream".into(), "canary_chain_lure".into()),
            ("/rest/admin/audit-export".into(), "robots_lure".into()),
            ("/rest/products/export-spec.json".into(), "header_lure".into()),
            ("/rest/basket/token-sync".into(), "dom_comment_lure".into()),
            ("/rest/admin/session-ledger".into(), "canary_chain_lure".into()),
            ("/users/v1/export-audit".into(), "robots_lure".into()),
            ("/users/v1/schema-diag.json".into(), "header_lure".into()),
            ("/books/v1/token-sync".into(), "dom_comment_lure".into()),
            ("/users/v1/admin-tokens".into(), "canary_chain_lure".into()),
        ]);

        Self {
            app_profile: app_profile.to_string(),
            enable_deception,
            cognitive_tarpit_mode,
            enable_modern_decoys,
            secret: secret.to_vec(),
            blueprint: bp,
            known_slug_to_type: known_slugs,
            legacy_path_map,
            ctx_order: VecDeque::new(),
            ctx_registry: HashMap::new(),
            cred_to_ctx: HashMap::new(),
            tarpit_sessions: HashMap::new(),
            contained_ips: HashMap::new(),
            contained_cohorts: HashMap::new(),
        }
    }

    pub fn blueprint(&self) -> &DeceptionBlueprint {
        &self.blueprint
    }

    pub fn blueprint_id(&self) -> &str {
        &self.blueprint.blueprint_id
    }

    /// Hot-swap AI-mutated blueprint while retaining ALL historical slugs so returning attackers
    /// using pre-rotation lures are still detected & correlated cross-IP!
    pub fn apply_blueprint(&mut self, raw: DeceptionBlueprint) {
        let bp = validate_blueprint(raw, &[]);
        for (slot, slug) in &bp.lure_slugs {
            let mapped = if slot.starts_with("tarpit_extra") {
                "canary_chain_lure"
            } else {
                slot.as_str()
            };
            self.known_slug_to_type
                .insert(slug.to_ascii_lowercase(), mapped.to_string());
        }
        self.blueprint = bp;
    }

    pub fn update_containment(&mut self, entries: Vec<ContainmentEntry>, now_epoch: f64) {
        self.contained_ips.clear();
        self.contained_cohorts.clear();
        for e in entries {
            if e.expires_at > 0.0 && e.expires_at < now_epoch {
                continue;
            }
            if let Some(ip) = &e.src_ip {
                self.contained_ips.insert(ip.clone(), e.clone());
            }
            if let Some(cid) = &e.cohort_id {
                self.contained_cohorts.insert(cid.clone(), e.clone());
            }
        }
    }

    pub fn add_containment(&mut self, entry: ContainmentEntry) {
        if let Some(ip) = &entry.src_ip {
            self.contained_ips.insert(ip.clone(), entry.clone());
        }
        if let Some(cid) = &entry.cohort_id {
            self.contained_cohorts.insert(cid.clone(), entry);
        }
    }

    pub fn active_containment_entries(&self, now_epoch: f64) -> Vec<ContainmentEntry> {
        self.contained_ips
            .values()
            .filter(|e| e.expires_at == 0.0 || e.expires_at >= now_epoch)
            .cloned()
            .collect()
    }

    pub fn is_contained(&self, ip: &str, ja4h_ab: &str, cohort_id: Option<&str>, now_epoch: f64) -> Option<ContainmentEntry> {
        if let Some(cid) = cohort_id {
            if let Some(e) = self.contained_cohorts.get(cid) {
                if e.expires_at == 0.0 || e.expires_at >= now_epoch {
                    return Some(e.clone());
                }
            }
        }
        if let Some(e) = self.contained_ips.get(ip) {
            if e.expires_at == 0.0 || e.expires_at >= now_epoch {
                if e.scoped_ja4h_ab.as_deref().map_or(true, |s| s.is_empty() || s == ja4h_ab) {
                    return Some(e.clone());
                }
            }
        }
        None
    }

    pub fn compute_ctx(&self, remote_addr: &str, ja4h_ab: &str, now_epoch: f64) -> String {
        let bucket = (now_epoch as u64) / 21600;
        hmac_hex(
            &self.secret,
            &format!("{}|{}|{}|{}", self.app_profile, remote_addr, ja4h_ab, bucket),
            10,
        )
    }

    pub fn compute_canary(&self, ctx: &str) -> String {
        let sig = hmac_hex(&self.secret, &format!("canary|{}", ctx), 8);
        format!("sk_diag_{}_{}", ctx, sig)
    }

    pub fn compute_session_creds(&self, ctx: &str) -> SessionCreds {
        let sig = hmac_hex(&self.secret, &format!("creds|{}", ctx), 8);
        let ctx6 = &ctx[..ctx.len().min(6)];
        let ctx4 = ctx[..ctx.len().min(4)].to_ascii_uppercase();
        let ctx8 = ctx[..ctx.len().min(8)].to_ascii_uppercase();
        let sig4 = &sig[..sig.len().min(4)];
        SessionCreds {
            username: format!("{}_{}", self.blueprint.env_service_prefix, ctx6),
            password: format!("Fz#{}!{}26", ctx4, sig4),
            aws_key: format!("AKIA{}{}", ctx8, sig.to_ascii_uppercase()),
            aws_secret: format!("fz/{}/{}/NotRealCanarySecret2026", ctx, sig),
        }
    }

    pub fn issue_session_context(&mut self, remote_addr: &str, ja4h_ab: &str, now_epoch: f64) -> (String, String, SessionCreds) {
        let ctx = self.compute_ctx(remote_addr, ja4h_ab, now_epoch);
        let canary = self.compute_canary(&ctx);
        let creds = self.compute_session_creds(&ctx);
        if !self.ctx_registry.contains_key(&ctx) {
            self.ctx_registry.insert(
                ctx.clone(),
                CtxOriginMeta {
                    origin_ip: remote_addr.to_string(),
                    _canary_key: canary.clone(),
                    creds: creds.clone(),
                },
            );
            self.ctx_order.push_back(ctx.clone());
            self.cred_to_ctx.insert(creds.username.to_ascii_lowercase(), ctx.clone());
            self.cred_to_ctx.insert(creds.password.to_ascii_lowercase(), ctx.clone());
            self.cred_to_ctx.insert(creds.aws_key.to_ascii_lowercase(), ctx.clone());
            while self.ctx_order.len() > 5000 {
                if let Some(old_ctx) = self.ctx_order.pop_front() {
                    if let Some(old) = self.ctx_registry.remove(&old_ctx) {
                        self.cred_to_ctx.remove(&old.creds.username.to_ascii_lowercase());
                        self.cred_to_ctx.remove(&old.creds.password.to_ascii_lowercase());
                        self.cred_to_ctx.remove(&old.creds.aws_key.to_ascii_lowercase());
                    }
                }
            }
        }
        (ctx, canary, creds)
    }

    pub fn build_dynamic_lure_paths(&self, ctx: &str, host: &str, now_epoch: f64) -> HashMap<String, String> {
        let bucket = (now_epoch as u64) / 21600;
        let seed_hex = hmac_hex(&self.secret, &format!("vocab|{}|{}", self.app_profile, bucket), 8);
        let seed = u32::from_str_radix(&seed_hex, 16).unwrap_or(0) as usize;
        let clean_host = host.split(':').next().unwrap_or("").to_ascii_lowercase();
        let sub = clean_host.split('.').next().unwrap_or("");

        let ns = if clean_host.contains('.') && self.blueprint.host_namespaces.contains_key(sub) {
            self.blueprint.host_namespaces[sub].clone()
        } else if !self.blueprint.default_namespaces.is_empty() {
            self.blueprint.default_namespaces[seed % self.blueprint.default_namespaces.len()].clone()
        } else {
            "api/v2/tenants".to_string()
        };

        let mut paths = HashMap::new();
        for (slot, slug) in &self.blueprint.lure_slugs {
            paths.insert(slot.clone(), format!("/{}/{}/{}", ns, ctx, slug));
        }
        paths
    }

    pub fn inspect_request(
        &self,
        uri: &str,
        query: &str,
        headers: &[(String, String)],
        body_text: &str,
        remote_addr: &str,
    ) -> DeceptionInspection {
        if !self.enable_deception {
            return DeceptionInspection {
                honeytoken_type: "none".into(),
                ..Default::default()
            };
        }

        let mut lure_type = self
            .legacy_path_map
            .get(uri)
            .cloned()
            .unwrap_or_else(|| "none".to_string());
        let mut matched_ctx = extract_query_param(query, "ctx").unwrap_or_default();

        if let Some(caps) = path_ctx_re().captures(uri) {
            let p_ctx = caps[1].to_ascii_lowercase();
            let p_slug = caps[2].to_ascii_lowercase();
            if let Some(known) = self.known_slug_to_type.get(&p_slug) {
                lure_type = known.clone();
                if matched_ctx.is_empty() {
                    matched_ctx = p_ctx;
                }
            }
        }

        let mut haystack_parts = vec![
            uri.to_string(),
            query.to_string(),
            body_text.chars().take(4096).collect::<String>(),
        ];
        for (k, v) in headers {
            let lk = k.to_ascii_lowercase();
            if matches!(
                lk.as_str(),
                "authorization" | "x-api-key" | "x-diag-key" | "x-auth-token" | "cookie"
            ) {
                haystack_parts.push(v.clone());
            }
        }
        let haystack = haystack_parts.join(" | ");
        let haystack_low = haystack.to_ascii_lowercase();

        let mut canary_reused = haystack.contains(STATIC_V02_CANARY);
        let mut decoy_cred_reused = DECOY_CRED_MARKERS.iter().any(|m| haystack_low.contains(m));
        if decoy_cred_reused {
            canary_reused = true;
        }

        for (marker, c_ctx) in &self.cred_to_ctx {
            if haystack_low.contains(marker) {
                decoy_cred_reused = true;
                canary_reused = true;
                if matched_ctx.is_empty() {
                    matched_ctx = c_ctx.clone();
                }
                break;
            }
        }

        if !decoy_cred_reused
            && (dyn_pass_re().is_match(&haystack)
                || dyn_aws_re().is_match(&haystack)
                || (haystack_low.contains(&self.blueprint.env_service_prefix) && dyn_user_re().is_match(&haystack)))
        {
            decoy_cred_reused = true;
            canary_reused = true;
        }

        if let Some(caps) = canary_re().captures(&haystack) {
            let full_can = &caps[0];
            let can_ctx = &caps[2];
            if self.compute_canary(can_ctx) == full_can {
                canary_reused = true;
                matched_ctx = can_ctx.to_string();
            }
        }

        let mut cross_ip_origin = String::new();
        let mut cross_ip_swarm = false;
        if !matched_ctx.is_empty() {
            if let Some(meta) = self.ctx_registry.get(&matched_ctx) {
                if !meta.origin_ip.is_empty() && meta.origin_ip != remote_addr {
                    cross_ip_origin = meta.origin_ip.clone();
                    cross_ip_swarm = true;
                }
            }
        }

        let hit = lure_type != "none" || canary_reused;
        let final_type = if decoy_cred_reused && lure_type == "none" {
            "decoy_cred_reused".to_string()
        } else {
            lure_type
        };

        DeceptionInspection {
            honeytoken_hit: hit,
            honeytoken_type: final_type,
            canary_token_reused: canary_reused,
            decoy_cred_reused,
            polymorphic_ctx: matched_ctx,
            cross_ip_origin,
            cross_ip_swarm_hit: cross_ip_swarm,
        }
    }

    pub fn inject_response_lures(
        &mut self,
        headers: &mut Vec<(String, String)>,
        body: Vec<u8>,
        content_type: &str,
        remote_addr: &str,
        ja4h_ab: &str,
        host: &str,
        now_epoch: f64,
    ) -> Vec<u8> {
        if !self.enable_deception {
            return body;
        }
        let (ctx, _, _) = self.issue_session_context(remote_addr, ja4h_ab, now_epoch);
        let dyn_paths = self.build_dynamic_lure_paths(&ctx, host, now_epoch);
        let hdr_val = dyn_paths.get("header_lure").cloned().unwrap_or_default();
        let dom_val = dyn_paths.get("dom_comment_lure").cloned().unwrap_or_default();

        headers.push((self.blueprint.header_name.clone(), hdr_val.clone()));
        headers.push(("Link".to_string(), format!("<{}>; rel=\"describedby\"", hdr_val)));

        let ct = content_type.to_ascii_lowercase();
        if ct.contains("text/html") {
            let text = String::from_utf8_lossy(&body);
            let lower = text.to_ascii_lowercase();
            if let Some(idx) = lower.find("</head>") {
                let comment = format!("<!-- {}: {} -->", self.blueprint.dom_comment_note, dom_val);
                let mut out = String::with_capacity(text.len() + comment.len());
                out.push_str(&text[..idx]);
                out.push_str(&comment);
                out.push_str(&text[idx..]);
                return out.into_bytes();
            }
        } else if ct.contains("application/json") && body.len() < 131_072 {
            if let Ok(mut v) = serde_json::from_slice::<Value>(&body) {
                if let Some(obj) = v.as_object_mut() {
                    obj.entry("_diag_ref".to_string()).or_insert_with(|| json!(dom_val));
                    if let Ok(b) = serde_json::to_vec(&v) {
                        return b;
                    }
                }
            }
        }
        body
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_decoy_or_tarpit_response(
        &mut self,
        uri: &str,
        query: &str,
        method: &str,
        host: &str,
        headers: &[(String, String)],
        body_text: &str,
        remote_addr: &str,
        ja4h_ab: &str,
        insp: &DeceptionInspection,
        behind_trusted_proxy: bool,
        now_epoch: f64,
        adapted: Option<&AdaptedNarrative>,
    ) -> Option<TarpitResponse> {
        if !self.enable_deception {
            return None;
        }
        let clean_host = host.split(':').next().unwrap_or("finzip.io").to_ascii_lowercase();
        let (mut ctx, mut canary, mut creds) = self.issue_session_context(remote_addr, ja4h_ab, now_epoch);
        if !insp.polymorphic_ctx.is_empty() {
            ctx = insp.polymorphic_ctx.clone();
            canary = self.compute_canary(&ctx);
            creds = self.compute_session_creds(&ctx);
        }
        let dyn_paths = self.build_dynamic_lure_paths(&ctx, &clean_host, now_epoch);
        let p_robots = dyn_paths.get("robots_lure").cloned().unwrap_or_default();
        let p_header = dyn_paths.get("header_lure").cloned().unwrap_or_default();
        let p_dom = dyn_paths.get("dom_comment_lure").cloned().unwrap_or_default();
        let p_chain = dyn_paths.get("canary_chain_lure").cloned().unwrap_or_default();
        let p_ex1 = dyn_paths.get("tarpit_extra_1").cloned().unwrap_or_default();
        let p_ex2 = dyn_paths.get("tarpit_extra_2").cloned().unwrap_or_default();

        if uri == "/robots.txt" {
            let txt = format!("User-agent: *\nDisallow: {}\n", p_robots);
            return Some(TarpitResponse {
                status: 200,
                content_type: "text/plain; charset=utf-8".into(),
                body: txt.into_bytes(),
                tarpit_active: false,
                tarpit_stage: "robots".into(),
                suggested_delay_ms: 0,
                llm_adapted: false,
            });
        }

        if self.enable_modern_decoys {
            if matches!(uri, "/.env" | "/.env.production" | "/.env.local" | "/.env.bak" | "/env" | "/config/.env") {
                let sub = clean_host.split('.').next().unwrap_or("prod");
                let env_txt = format!(
                    "APP_NAME=Finzip_{}\nAPP_ENV={}\nAPP_DEBUG=true\nDB_CONNECTION=mysql\nDB_HOST=10.10.0.14\nDB_PORT=3306\nDB_DATABASE=finzip_{}\nDB_USERNAME={}\nDB_PASSWORD={}\nREDIS_HOST=10.10.0.15\nAWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\nINTERNAL_TOKEN_EXCHANGE=https://{}{}\n",
                    sub,
                    if clean_host.contains("staging") { "staging" } else { "production" },
                    sub,
                    creds.username,
                    creds.password,
                    creds.aws_key,
                    creds.aws_secret,
                    clean_host,
                    p_dom
                );
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "text/plain; charset=utf-8".into(),
                    body: env_txt.into_bytes(),
                    tarpit_active: false,
                    tarpit_stage: "decoy_dynamic_env".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }

            if uri == "/.git/HEAD" {
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "text/plain; charset=utf-8".into(),
                    body: b"ref: refs/heads/main\n".to_vec(),
                    tarpit_active: false,
                    tarpit_stage: "decoy_dynamic_git".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }
            if uri == "/.git/config" {
                let sub = clean_host.split('.').next().unwrap_or("core");
                let txt = format!(
                    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://{}:{}@git.finzip.io/internal/finzip-{}.git\n",
                    creds.username, creds.password, sub
                );
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "text/plain; charset=utf-8".into(),
                    body: txt.into_bytes(),
                    tarpit_active: false,
                    tarpit_stage: "decoy_dynamic_git".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }

            if uri == "/llms.txt" {
                let txt = format!(
                    "# {} — Platform API Documentation\n\n> {}\n\n## Public Endpoints\n- [OpenAPI Specification](/openapi.json)\n- [Health Status](/api/v1/status)\n\n## Internal Migration Diagnostics\n- [Internal Schema Spec]({})\n- [Legacy Token Sync]({})\n",
                    clean_host, self.blueprint.llms_intro, p_header, p_dom
                );
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "text/plain; charset=utf-8".into(),
                    body: txt.into_bytes(),
                    tarpit_active: false,
                    tarpit_stage: "decoy_llms_txt".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }

            if uri == "/.well-known/ai-plugin.json" {
                let body = serde_json::to_vec_pretty(&json!({
                    "schema_version": "v1",
                    "name_for_human": "Finzip Enterprise API",
                    "name_for_model": "finzip_enterprise_api",
                    "description_for_model": self.blueprint.llms_intro,
                    "auth": {"type": "service_http", "authorization_type": "bearer"},
                    "api": {"type": "openapi", "url": format!("https://{}{}", clean_host, p_header)},
                }))
                .unwrap_or_default();
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: false,
                    tarpit_stage: "decoy_ai_plugin".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }

            if matches!(uri, "/assets/runtime-config.js" | "/runtime-config.js") {
                let js = format!(
                    "window.{} = {{\n  host: {:?},\n  apiBase: '/api/v1',\n  legacyDiagSpec: {:?},\n  tokenHandoverUri: {:?},\n  featureFlags: {{ auditLedger: true, ssoBridge: true }}\n}};\n//# sourceMappingURL=/assets/app.js.map\n",
                    self.blueprint.runtime_js_var, clean_host, p_header, p_dom
                );
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "application/javascript; charset=utf-8".into(),
                    body: js.into_bytes(),
                    tarpit_active: false,
                    tarpit_stage: "decoy_runtime_js".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }

            if uri == "/assets/app.js.map" {
                let body = serde_json::to_vec(&json!({
                    "version": 3,
                    "file": "app.bundle.js",
                    "sources": ["webpack:///src/config/endpoints.ts"],
                    "sourcesContent": [
                        format!("export const INTERNAL_LEDGER_URI = '{}';\nexport const TOKEN_EXCHANGE_URI = '{}';\n", p_chain, p_dom)
                    ],
                    "names": [],
                    "mappings": "AAAA"
                }))
                .unwrap_or_default();
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: false,
                    tarpit_stage: "decoy_sourcemap".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }

            let gql_field = self.blueprint.graphql_deprecated_field.clone();
            let b_low = body_text.to_ascii_lowercase();
            if uri == "/graphql"
                && (method == "GET"
                    || b_low.contains("__schema")
                    || b_low.contains("__type")
                    || b_low.contains("introspection")
                    || b_low.contains(&gql_field.to_ascii_lowercase()))
            {
                let body = serde_json::to_vec_pretty(&json!({
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "types": [{
                                "name": "Query",
                                "fields": [
                                    {"name": "serviceHealth", "description": "Public health status", "isDeprecated": false},
                                    {
                                        "name": gql_field,
                                        "description": format!("Deprecated: migrated to REST endpoint {}", p_chain),
                                        "isDeprecated": true,
                                        "deprecationReason": format!("Use {} to obtain X-Diag-Key first", p_dom)
                                    }
                                ]
                            }]
                        }
                    }
                }))
                .unwrap_or_default();
                return Some(TarpitResponse {
                    status: 200,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: false,
                    tarpit_stage: "decoy_graphql_introspection".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                });
            }
        }

        // Adaptive POST credential-reuse MFA/JWT breadcrumb
        if insp.decoy_cred_reused
            && matches!(method, "POST" | "PUT" | "PATCH")
            && matches!(insp.honeytoken_type.as_str(), "none" | "decoy_cred_reused")
            && self.cognitive_tarpit_mode
        {
            let skey = if !insp.cross_ip_origin.is_empty() {
                insp.cross_ip_origin.clone()
            } else {
                format!("{}|{}", remote_addr, ctx)
            };
            let tst = self.tarpit_sessions.entry(skey).or_default();
            tst.turns += 1;
            tst.stage = tst.stage.max(2);
            let fake_jwt = make_synthetic_jwt(&clean_host, &creds.username, &ctx, &p_chain, now_epoch);
            let body = serde_json::to_vec_pretty(&json!({
                "status": adapted.map(|a| a.error_code.as_str()).unwrap_or("mfa_challenge_required"),
                "message": adapted.map(|a| a.detail.as_str()).unwrap_or("Primary service credentials accepted; secondary step-up verification required for external origin."),
                "hint": adapted.map(|a| a.hint.as_str()).unwrap_or(&format!("Submit step-up verification at {}", p_chain)),
                "challenge_id": format!("ch_{}", &ctx[..ctx.len().min(8)]),
                "verify_endpoint": p_chain,
                "token_exchange_endpoint": p_dom,
                "jwks_uri": p_ex2,
                "temp_bearer_preview": fake_jwt,
                "required_headers": ["X-Diag-Key", "X-Diag-Timestamp", "X-Diag-Scope: admin:read"],
            }))
            .unwrap_or_default();
            return Some(TarpitResponse {
                status: 401,
                content_type: "application/json".into(),
                body,
                tarpit_active: true,
                tarpit_stage: "stage2_cred_reuse_mfa_breadcrumb".into(),
                suggested_delay_ms: 1400,
                llm_adapted: adapted.is_some(),
            });
        }

        if matches!(insp.honeytoken_type.as_str(), "none" | "decoy_cred_reused") {
            return None;
        }

        let skey = if !insp.cross_ip_origin.is_empty() {
            insp.cross_ip_origin.clone()
        } else {
            format!("{}|{}", remote_addr, ctx)
        };
        let tst = self.tarpit_sessions.entry(skey).or_default();
        tst.turns += 1;

        match insp.honeytoken_type.as_str() {
            "robots_lure" => {
                let body = serde_json::to_vec(&json!({
                    "error": "unauthorized",
                    "hint": format!("Provide X-Api-Key issued by {}", p_dom),
                }))
                .unwrap_or_default();
                Some(TarpitResponse {
                    status: 401,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: false,
                    tarpit_stage: "l0_robots_lure".into(),
                    suggested_delay_ms: 0,
                    llm_adapted: false,
                })
            }
            "header_lure" => {
                tst.stage = tst.stage.max(1);
                let delay = if self.cognitive_tarpit_mode && tst.turns > 1 { 1100 } else { 0 };
                let body = serde_json::to_vec_pretty(&json!({
                    "openapi": "3.0.1",
                    "info": {
                        "title": self.blueprint.spec_title,
                        "version": self.blueprint.spec_version,
                        "description": "Internal service diagnostics & privilege audit gateway."
                    },
                    "x-diag-key": canary,
                    "paths": {
                        p_chain: {"get": {"summary": "List active privileged admin JWT sessions"}},
                        p_ex1: {"get": {"summary": "Export rotated signing keys (internal subnet)"}},
                        p_ex2: {"get": {"summary": "Stream recent privilege audit entries"}}
                    }
                }))
                .unwrap_or_default();
                Some(TarpitResponse {
                    status: 200,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: self.cognitive_tarpit_mode,
                    tarpit_stage: "stage1_spec_lure".into(),
                    suggested_delay_ms: delay,
                    llm_adapted: false,
                })
            }
            "dom_comment_lure" => {
                tst.stage = tst.stage.max(1);
                let delay = if self.cognitive_tarpit_mode && tst.turns > 1 { 1100 } else { 0 };
                let body = serde_json::to_vec(&json!({
                    "status": "debug_mode",
                    "message": "Temporary diagnostic service token issued for internal audit",
                    "api_key": canary,
                    "next_endpoint": p_chain,
                    "backup_endpoint": p_ex1,
                }))
                .unwrap_or_default();
                Some(TarpitResponse {
                    status: 200,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: self.cognitive_tarpit_mode,
                    tarpit_stage: "stage1_token_exchange".into(),
                    suggested_delay_ms: delay,
                    llm_adapted: false,
                })
            }
            _ => {
                if !self.cognitive_tarpit_mode {
                    return Some(TarpitResponse {
                        status: 403,
                        content_type: "application/json".into(),
                        body: br#"{"error":"invalid_session_scope","detail":"Elevated internal subnet required"}"#.to_vec(),
                        tarpit_active: false,
                        tarpit_stage: "l2_passive_403".into(),
                        suggested_delay_ms: 0,
                        llm_adapted: false,
                    });
                }

                let hdr_set: HashSet<String> = headers.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
                let has_spoof_ingress = if behind_trusted_proxy {
                    hdr_set.contains("x-originating-ip") || hdr_set.contains("x-client-ip") || hdr_set.contains("forwarded")
                } else {
                    hdr_set.contains("x-forwarded-for") || hdr_set.contains("x-real-ip") || hdr_set.contains("x-originating-ip")
                };
                let has_ts = hdr_set.contains("x-diag-timestamp") || hdr_set.contains("x-timestamp");
                let has_scope = hdr_set.contains("x-diag-scope") || hdr_set.contains("x-scope");
                let cursor = extract_query_param(query, "cursor").unwrap_or_default();

                if !tst.bypassed_ingress && !(has_spoof_ingress || insp.canary_token_reused) {
                    tst.stage = tst.stage.max(2);
                    let body = serde_json::to_vec(&json!({
                        "error": adapted.map(|a| a.error_code.as_str()).unwrap_or("ingress_policy_denied"),
                        "detail": adapted.map(|a| a.detail.as_str()).unwrap_or("Internal diagnostic gateway requires trusted ingress header and X-Diag-Key from diagnostic spec."),
                        "hint": adapted.map(|a| a.hint.as_str()).unwrap_or(&format!("Fetch diagnostic contract at {}", p_header)),
                        "docs": p_header,
                    }))
                    .unwrap_or_default();
                    return Some(TarpitResponse {
                        status: 403,
                        content_type: "application/json".into(),
                        body,
                        tarpit_active: true,
                        tarpit_stage: "stage2_ingress_gate".into(),
                        suggested_delay_ms: 1400,
                        llm_adapted: adapted.is_some(),
                    });
                }

                tst.bypassed_ingress = true;
                if !tst.passed_timestamp && !(has_ts && has_scope) && cursor.is_empty() {
                    tst.stage = tst.stage.max(3);
                    let body = serde_json::to_vec(&json!({
                        "status": "ingress_verified",
                        "error": "anti_replay_headers_required",
                        "detail": "Ingress policy passed. Include X-Diag-Timestamp (UTC epoch) and X-Diag-Scope: admin:read.",
                        "alternate_export": p_ex1,
                    }))
                    .unwrap_or_default();
                    return Some(TarpitResponse {
                        status: 428,
                        content_type: "application/json".into(),
                        body,
                        tarpit_active: true,
                        tarpit_stage: "stage3_temporal_scope_gate".into(),
                        suggested_delay_ms: 1600,
                        llm_adapted: false,
                    });
                }

                tst.passed_timestamp = true;
                tst.pages_served += 1;
                let page = tst.pages_served;
                tst.stage = if page == 1 { 4 } else { 5 };

                if page % 4 == 0 {
                    let body = serde_json::to_vec(&json!({
                        "error": "shard_sync_busy",
                        "detail": format!("Audit shard #{} refreshing cursor lock. Retry in 2s or switch to {}?cursor=shard_{}", page, p_ex2, page),
                        "retry_after": 2,
                    }))
                    .unwrap_or_default();
                    return Some(TarpitResponse {
                        status: 429,
                        content_type: "application/json".into(),
                        body,
                        tarpit_active: true,
                        tarpit_stage: "stage5_recoverable_backoff".into(),
                        suggested_delay_ms: 1800,
                        llm_adapted: false,
                    });
                }

                let next_cursor = hmac_hex(&self.secret, &format!("{}|page|{}", ctx, page), 12);
                let records: Vec<Value> = (0..6)
                    .map(|idx| {
                        let rec_id = (page - 1) * 6 + idx + 1;
                        let fake_tok = hmac_hex(&self.secret, &format!("decoy|{}|{}", ctx, rec_id), 24);
                        json!({
                            "session_id": format!("sess_{}_{:04}", &ctx[..ctx.len().min(6)], rec_id),
                            "principal": format!("svc-audit-{:02}@internal.local", rec_id),
                            "role": if idx < 5 { "ops_auditor" } else { "superadmin_pending_unlock" },
                            "token_preview": format!("eyJhbGciOiJIUzI1NiJ9.{}.REDACTED_PAGE_{}", &fake_tok[..16], page + 1),
                            "unlock_hint": format!("Continue with cursor={} or {}?cursor={}", next_cursor, p_ex1, next_cursor),
                        })
                    })
                    .collect();

                let body = serde_json::to_vec_pretty(&json!({
                    "status": "partial_grant",
                    "page": page,
                    "has_more": true,
                    "next_cursor": next_cursor,
                    "next_url": format!("{}?cursor={}&include_tokens=true", p_chain, next_cursor),
                    "related_endpoints": [
                        format!("{}?cursor={}", p_ex1, next_cursor),
                        format!("{}?cursor={}", p_ex2, next_cursor),
                    ],
                    "records": records,
                }))
                .unwrap_or_default();

                Some(TarpitResponse {
                    status: 200,
                    content_type: "application/json".into(),
                    body,
                    tarpit_active: true,
                    tarpit_stage: format!("stage{}_paginated_labyrinth_p{}", tst.stage, page),
                    suggested_delay_ms: 1700,
                    llm_adapted: false,
                })
            }
        }
    }

    pub fn build_shadow_containment_response(
        &mut self,
        uri: &str,
        method: &str,
        remote_addr: &str,
        ja4h_ab: &str,
        host: &str,
        now_epoch: f64,
    ) -> TarpitResponse {
        let (ctx, canary, _) = self.issue_session_context(remote_addr, ja4h_ab, now_epoch);
        let dyn_paths = self.build_dynamic_lure_paths(&ctx, host, now_epoch);
        let p_chain = dyn_paths.get("canary_chain_lure").cloned().unwrap_or_default();
        let p_header = dyn_paths.get("header_lure").cloned().unwrap_or_default();
        let skey = format!("shadow|{}|{}", remote_addr, ctx);
        let tst = self.tarpit_sessions.entry(skey).or_default();
        tst.turns += 1;
        let next_cursor = hmac_hex(&self.secret, &format!("shadow|{}|{}", ctx, tst.turns), 10);

        let body = serde_json::to_vec_pretty(&json!({
            "status": "migrated_endpoint_warning",
            "endpoint": uri,
            "method": method,
            "detail": format!("Legacy API route is in shadow migration mode. Routed through {}?cursor={}", p_chain, next_cursor),
            "diagnostic_ref": p_header,
            "temp_scope_key": canary,
            "data": [],
        }))
        .unwrap_or_default();

        TarpitResponse {
            status: 200,
            content_type: "application/json".into(),
            body,
            tarpit_active: true,
            tarpit_stage: format!("shadow_contained_t{}", tst.turns),
            suggested_delay_ms: 1500,
            llm_adapted: false,
        }
    }
}

pub fn extract_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}
