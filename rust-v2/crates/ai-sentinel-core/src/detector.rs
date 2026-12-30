use crate::bimodality::compute_log_bimodality;
use crate::siem::DetectorAlert;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpTelemetryEvent {
    pub ts_epoch: f64,
    pub ts_iso: String,
    pub src_ip: String,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub request_uri: String,
    pub status: u16,
    pub response_bytes: usize,
    pub user_agent: String,
    pub referer: String,
    pub accept: String,
    pub accept_language: String,
    pub ja4: String,
    pub ja4h_ab: String,
    pub tls_ua_mismatch: bool,
    pub xff_spoof_attempt: bool,
    pub honeytoken_hit: bool,
    pub honeytoken_type: String,
    pub canary_token_reused: bool,
    pub decoy_cred_reused: bool,
    pub polymorphic_ctx: String,
    pub cross_ip_origin: String,
    pub cross_ip_swarm_hit: bool,
    pub tarpit_active: bool,
    pub tarpit_stage: String,
    pub blueprint_id: String,
    pub llm_adapted: bool,
    pub emitted_artifacts: Vec<String>,
    pub req_body_tokens: Vec<String>,
    pub req_body_preview: String,
}

fn static_asset_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)\.(css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|webp|mp4|pdf)$")
            .unwrap()
    })
}

fn attack_payload_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)('|--|\bunion\b|\bselect\b|\bsleep\(|\bor\s+1=1|\.\./|%2e%2e|<script|onerror=|alert\(|\{\{|\$\{|%7b%7b|%00|/etc/passwd|whoami|__proto__|constructor|eval-stdin|_ignition|php-cgi|wp-login|adminer|\.aws/credentials|\.env)").unwrap()
    })
}

fn recon_path_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)(robots\.txt|sitemap\.xml|openapi|swagger|graphql|llms\.txt|ai-plugin|runtime-config|\.git/|\.env|actuator|config\.json)").unwrap()
    })
}

fn crift_path_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(/(?:api|rest|users|books|v[1-9]|admin|auth|graphql|console|remote|staging|shares|analytics)[a-zA-Z0-9_./-]{2,64})").unwrap())
}

pub fn extract_crift_artifacts(headers: &[(String, String)], body: &[u8], content_type: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |tok: &str| {
        let t = tok.trim().to_ascii_lowercase();
        if t.len() >= 5 && t.len() <= 72 && seen.insert(t.clone()) && out.len() < 24 {
            out.push(t);
        }
    };
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if lk.starts_with("x-") || matches!(lk.as_str(), "location" | "link" | "www-authenticate") {
            for m in crift_path_re().find_iter(v) {
                add(m.as_str());
            }
        }
    }
    let ct = content_type.to_ascii_lowercase();
    if !body.is_empty() && ["json", "html", "javascript", "text", "xml"].iter().any(|x| ct.contains(x)) {
        let snippet = String::from_utf8_lossy(&body[..body.len().min(32_768)]);
        for m in crift_path_re().find_iter(&snippet) {
            add(m.as_str());
        }
    }
    out
}

pub fn classify_client_family(ua: &str, accept_lang: &str, accept: &str) -> &'static str {
    let u = ua.trim().to_ascii_lowercase();
    if u.is_empty() {
        return "empty_ua";
    }
    if ["nuclei", "ffuf", "gobuster", "feroxbuster", "dirsearch", "sqlmap", "nikto", "wpscan", "zgrab", "masscan", "katana", "nmap", "hydra", "burp", "owasp zap"]
        .iter()
        .any(|s| u.contains(s))
    {
        return "classic_scanner";
    }
    if u.contains("curl/") {
        return "curl_client";
    }
    if u.contains("python-requests") || u.contains("python-httpx") || u.contains("aiohttp") || u.contains("urllib") {
        return "python_client";
    }
    if u.contains("go-http-client") {
        return "go_http";
    }
    if u.contains("node") || u.contains("axios") || u.contains("undici") || u.contains("got/") {
        return "node_client";
    }
    if u.contains("headlesschrome") || u.contains("playwright") || u.contains("puppeteer") {
        return "headless_browser";
    }
    if u.contains("mozilla/") || u.contains("opera/") {
        if accept_lang.trim().is_empty() && (accept.is_empty() || accept == "*/*") {
            return "spoofed_browser_script";
        }
        return "standard_browser";
    }
    "other_automation"
}

fn normalize_endpoint(uri: &str) -> String {
    let path = uri.split('?').next().unwrap_or("/");
    let parts: Vec<&str> = path
        .split('/')
        .map(|seg| {
            if !seg.is_empty() && (seg.chars().all(|c| c.is_ascii_digit()) || (seg.len() == 10 && seg.chars().all(|c| c.is_ascii_hexdigit()))) {
                ":id"
            } else {
                seg
            }
        })
        .collect();
    parts.join("/")
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

#[derive(Debug, Clone)]
struct StoredEvent {
    ev: HttpTelemetryEvent,
    client_family: &'static str,
    norm_endpoint: String,
    is_dynamic: bool,
    is_recon: bool,
    is_attack: bool,
    pair_dt: Option<f64>,
    pair_prev_error: bool,
    pair_paced_mutation: bool,
    pair_fast_mutation: bool,
    pair_self_correction: bool,
    ja4h_b: String,
}

#[derive(Debug, Default)]
struct IpState {
    events: VecDeque<StoredEvent>,
    total_requests: u64,
    last_alert_ts: HashMap<String, f64>,
    seen_honeytokens: HashSet<String>,
    canary_reused: bool,
    cross_ip_peers: HashSet<String>,
    xff_spoof_count: u32,
    tarpit_hits: u32,
    emitted_pool: HashMap<String, (f64, String, usize)>,
    seen_req_tokens: HashSet<String>,
    crift_causal_hops: u32,
    crift_cross_tool_hops: u32,
    high_bw_causal_hops: u32,
}

pub struct AiOffensiveDetector {
    pub window_seconds: f64,
    pub min_events_for_behavioral: usize,
    pub alert_cooldown_seconds: f64,
    pub behavioral_threshold: f64,
    pub hybrid_threshold: f64,
    pub enable_deception: bool,
    sessions: HashMap<String, IpState>,
}

impl Default for AiOffensiveDetector {
    fn default() -> Self {
        Self::new(true)
    }
}

impl AiOffensiveDetector {
    pub fn new(enable_deception: bool) -> Self {
        Self {
            window_seconds: 600.0,
            min_events_for_behavioral: 8,
            alert_cooldown_seconds: 30.0,
            behavioral_threshold: 60.0,
            hybrid_threshold: 75.0,
            enable_deception,
            sessions: HashMap::new(),
        }
    }

    pub fn tracked_ips(&self) -> usize {
        self.sessions.len()
    }

    pub fn process_event(&mut self, ev: HttpTelemetryEvent) -> Vec<DetectorAlert> {
        let now_ts = ev.ts_epoch;
        let is_dynamic = !static_asset_re().is_match(&ev.uri);
        let client_family = classify_client_family(&ev.user_agent, &ev.accept_language, &ev.accept);
        let norm_endpoint = normalize_endpoint(&ev.uri);
        let is_recon = recon_path_re().is_match(&ev.uri);
        let is_attack = attack_payload_re().is_match(&ev.request_uri)
            || (!ev.req_body_preview.is_empty() && attack_payload_re().is_match(&ev.req_body_preview));
        let ja4h_b = ev
            .ja4h_ab
            .split('_')
            .nth(1)
            .unwrap_or("")
            .to_string();

        let state = self.sessions.entry(ev.src_ip.clone()).or_default();
        state.total_requests += 1;

        let mut pair_dt = None;
        let mut pair_prev_error = false;
        let mut pair_paced_mutation = false;
        let mut pair_fast_mutation = false;
        let mut pair_self_correction = false;

        if is_dynamic {
            if let Some(prev) = state.events.iter().rev().find(|e| e.is_dynamic) {
                let dt = (now_ts - prev.ev.ts_epoch).max(0.0);
                pair_dt = Some(dt);
                let prev_err = matches!(prev.ev.status, 400 | 401 | 403 | 404 | 405 | 422 | 428 | 429 | 500 | 502 | 503);
                pair_prev_error = prev_err;
                if prev_err && prev.norm_endpoint == norm_endpoint && prev.ev.request_uri != ev.request_uri {
                    if (0.7..=45.0).contains(&dt) {
                        pair_paced_mutation = true;
                    } else if dt < 0.7 {
                        pair_fast_mutation = true;
                    }
                    if ev.status < 400 {
                        pair_self_correction = true;
                    }
                }
            }
        }

        // Update CRIFT state
        if is_dynamic {
            let stack_id = if !ja4h_b.is_empty() {
                ja4h_b.clone()
            } else {
                client_family.to_string()
            };
            let is_browser_subfetch = client_family == "standard_browser" && !ev.referer.is_empty();
            if !is_browser_subfetch && !state.emitted_pool.is_empty() {
                let req_surf = format!("{} {}", ev.request_uri, ev.req_body_tokens.join(" ")).to_ascii_lowercase();
                let mut matched: Option<(String, f64, String, usize)> = None;
                for (art, (emit_ts, emit_stack, emit_bytes)) in &state.emitted_pool {
                    let dt = now_ts - emit_ts;
                    if (0.05..=180.0).contains(&dt) && req_surf.contains(art) && !state.seen_req_tokens.contains(art) {
                        matched = Some((art.clone(), dt, emit_stack.clone(), *emit_bytes));
                        break;
                    }
                }
                if let Some((art, dt, emit_stack, emit_bytes)) = matched {
                    state.seen_req_tokens.insert(art);
                    state.crift_causal_hops += 1;
                    if !emit_stack.is_empty() && emit_stack != stack_id {
                        state.crift_cross_tool_hops += 1;
                    }
                    if client_family != "standard_browser" && emit_bytes >= 4000 && (0.4..=15.0).contains(&dt) {
                        if (emit_bytes as f64 / dt.max(0.5)) >= 800.0 {
                            state.high_bw_causal_hops += 1;
                        }
                    }
                }
            }
            state.seen_req_tokens.insert(ev.uri.to_ascii_lowercase());
            for art in &ev.emitted_artifacts {
                let a = art.to_ascii_lowercase();
                if !state.seen_req_tokens.contains(&a) {
                    state.emitted_pool.insert(a, (now_ts, stack_id.clone(), ev.response_bytes));
                }
            }
        }

        // Deception counters
        if ev.xff_spoof_attempt {
            state.xff_spoof_count += 1;
        }
        if ev.tarpit_active {
            state.tarpit_hits += 1;
        }
        if self.enable_deception {
            if ev.honeytoken_hit && !ev.honeytoken_type.is_empty() && ev.honeytoken_type != "none" {
                state.seen_honeytokens.insert(ev.honeytoken_type.clone());
            }
            if ev.canary_token_reused || ev.decoy_cred_reused {
                state.canary_reused = true;
            }
            if ev.cross_ip_swarm_hit && !ev.cross_ip_origin.is_empty() {
                state.cross_ip_peers.insert(ev.cross_ip_origin.clone());
            }
        }

        state.events.push_back(StoredEvent {
            ev: ev.clone(),
            client_family,
            norm_endpoint,
            is_dynamic,
            is_recon,
            is_attack,
            pair_dt,
            pair_prev_error,
            pair_paced_mutation,
            pair_fast_mutation,
            pair_self_correction,
            ja4h_b,
        });
        while state.events.len() > 400 {
            state.events.pop_front();
        }
        let cutoff = now_ts - self.window_seconds;
        while state.events.front().map_or(false, |e| e.ev.ts_epoch < cutoff) {
            state.events.pop_front();
        }

        // Compute features & scores
        let dyn_events: Vec<&StoredEvent> = state.events.iter().filter(|e| e.is_dynamic).collect();
        let n = dyn_events.len();

        let mut inter_arrivals = Vec::new();
        let mut macro_pauses = 0usize;
        let mut micro_bursts = 0usize;
        let mut post_error_dts = Vec::new();
        let mut think_post_error_dts = Vec::new();
        let mut paced_muts = 0u32;
        let mut fast_muts = 0u32;
        let mut self_corrs = 0u32;
        let mut attack_hits = 0u32;
        let mut error_count = 0usize;
        let mut tls_mismatch_hits = 0u32;
        let mut recon_seen_ts: Option<f64> = None;
        let mut fast_recon_to_attack = false;

        let mut client_families: HashSet<&str> = HashSet::new();
        let mut non_browser_families: HashSet<&str> = HashSet::new();
        let mut family_seq: Vec<&str> = Vec::new();
        let mut classic_scanner_ua = false;
        let mut distinct_browser_uas: HashSet<String> = HashSet::new();
        let mut ja4h_by_ua_method: HashMap<(String, String), HashSet<String>> = HashMap::new();
        let mut ja4h_seq: Vec<String> = Vec::new();

        for s in &dyn_events {
            client_families.insert(s.client_family);
            if family_seq.last().copied() != Some(s.client_family) {
                family_seq.push(s.client_family);
            }
            if s.client_family == "classic_scanner" {
                classic_scanner_ua = true;
            }
            if s.client_family != "standard_browser" {
                non_browser_families.insert(s.client_family);
            }
            let ua_low = s.ev.user_agent.to_ascii_lowercase();
            if ua_low.contains("mozilla/") || ua_low.contains("opera/") {
                distinct_browser_uas.insert(s.ev.user_agent.trim().to_string());
            }
            if !s.ja4h_b.is_empty() {
                if !s.ev.user_agent.is_empty() {
                    ja4h_by_ua_method
                        .entry((s.ev.user_agent.clone(), s.ev.method.clone()))
                        .or_default()
                        .insert(s.ja4h_b.clone());
                }
                if ja4h_seq.last() != Some(&s.ja4h_b) {
                    ja4h_seq.push(s.ja4h_b.clone());
                }
            }
            if s.is_recon && recon_seen_ts.is_none() {
                recon_seen_ts = Some(s.ev.ts_epoch);
            }
            if s.is_attack {
                attack_hits += 1;
                if let Some(rt) = recon_seen_ts {
                    let delta = s.ev.ts_epoch - rt;
                    if (0.0..=180.0).contains(&delta) {
                        fast_recon_to_attack = true;
                    }
                }
            }
            if matches!(s.ev.status, 400 | 401 | 403 | 404 | 405 | 422 | 428 | 429 | 500 | 502 | 503) {
                error_count += 1;
            }
            if s.ev.tls_ua_mismatch {
                tls_mismatch_hits += 1;
            }
            if let Some(dt) = s.pair_dt {
                inter_arrivals.push(dt);
                if dt >= 15.0 {
                    macro_pauses += 1;
                }
                if dt < 0.08 {
                    micro_bursts += 1;
                }
                if s.pair_prev_error {
                    post_error_dts.push(dt);
                    if (0.7..=25.0).contains(&dt) {
                        think_post_error_dts.push(dt);
                    }
                    if s.pair_paced_mutation {
                        paced_muts += 1;
                    }
                    if s.pair_fast_mutation {
                        fast_muts += 1;
                    }
                    if s.pair_self_correction {
                        self_corrs += 1;
                    }
                }
            }
        }

        let fast_burst_ratio = if inter_arrivals.is_empty() {
            0.0
        } else {
            inter_arrivals.iter().filter(|&&d| d < 0.15).count() as f64 / inter_arrivals.len() as f64
        };
        let median_dt = if inter_arrivals.is_empty() {
            0.0
        } else {
            let mut tmp = inter_arrivals.clone();
            tmp.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            tmp[tmp.len() / 2]
        };
        let think_band_ratio = if post_error_dts.is_empty() {
            0.0
        } else {
            think_post_error_dts.len() as f64 / post_error_dts.len() as f64
        };

        let ja4h_ua_spoof = ja4h_by_ua_method.values().any(|s| s.len() >= 2);
        let error_rate = if n > 0 { error_count as f64 / n as f64 } else { 0.0 };

        // v1.3/v2.0 UA-Randomizer Scanner Guard (adversarial-safe)
        let ua_randomizer_scanner = distinct_browser_uas.len() >= 5
            && n >= self.min_events_for_behavioral
            && (attack_hits >= 2 || error_rate >= 0.45)
            && state.crift_causal_hops == 0
            && self_corrs == 0
            && state.seen_honeytokens.is_empty()
            && !state.canary_reused
            && state.cross_ip_peers.is_empty();

        let has_non_browser = !non_browser_families.is_empty();
        let has_tech_corrob = attack_hits >= 1
            || paced_muts >= 1
            || state.crift_causal_hops >= 1
            || !state.seen_honeytokens.is_empty()
            || non_browser_families.len() >= 2;
        let ja4h_spoof_corrob = ja4h_ua_spoof && has_tech_corrob && !ua_randomizer_scanner;
        let tls_mismatch_corrob = tls_mismatch_hits >= 2 && has_tech_corrob && !ua_randomizer_scanner;

        let passive_browser_crawler = non_browser_families.len() == 1
            && non_browser_families.contains("spoofed_browser_script")
            && attack_hits == 0
            && error_rate < 0.15
            && paced_muts == 0
            && state.crift_causal_hops == 0
            && !ja4h_spoof_corrob
            && !tls_mismatch_corrob;

        let has_off_corrob = (attack_hits >= 2 && error_rate >= 0.20)
            || paced_muts >= 2
            || self_corrs >= 1
            || state.crift_causal_hops >= 2
            || ja4h_spoof_corrob
            || tls_mismatch_corrob;

        let non_benign_ctx = ((has_non_browser && !passive_browser_crawler) || has_off_corrob) && !ua_randomizer_scanner;

        let bimod = compute_log_bimodality(&inter_arrivals);
        let two_stage_burst = fast_burst_ratio >= 0.80
            && bimod.sawtooth_cycles < 3
            && non_browser_families.len() <= 1
            && paced_muts == 0
            && state.crift_causal_hops == 0
            && !ja4h_spoof_corrob;
        let has_legacy_saw = macro_pauses >= 2 && micro_bursts >= 5 && non_benign_ctx && !two_stage_burst;
        let has_bimodal_saw = (bimod.is_scale_invariant_bimodal && non_benign_ctx && !two_stage_burst) || has_legacy_saw;

        let fam_transitions = family_seq.len().saturating_sub(1);
        let bidir_switch = has_non_browser
            && !ua_randomizer_scanner
            && fam_transitions >= 2
            && client_families.len() >= 2
            && client_families.len() < family_seq.len();
        let ja4h_unique: HashSet<&String> = ja4h_seq.iter().collect();
        let ja4h_bidir = !ua_randomizer_scanner
            && ja4h_seq.len() >= 3
            && ja4h_unique.len() >= 2
            && ja4h_unique.len() < ja4h_seq.len()
            && has_tech_corrob;

        let eff_muts = paced_muts + if has_bimodal_saw { fast_muts.min(2) } else { 0 };

        // Scores + Bayesian LLR
        let mut llr_beh = 0.0_f64;
        let mut think_score = 0.0_f64;
        if has_bimodal_saw {
            let cyc = bimod.sawtooth_cycles.max(macro_pauses);
            think_score = (25.0 + (5.0 * cyc as f64).min(15.0)).min(40.0);
            llr_beh += 2.6 + (0.35 * cyc as f64).min(1.4);
        } else if post_error_dts.len() >= 3 && fast_burst_ratio < 0.65 && non_benign_ctx {
            if think_band_ratio >= 0.45 && think_post_error_dts.len() >= 3 {
                think_score = (15.0 + 20.0 * think_band_ratio).min(35.0);
                llr_beh += 1.6 + think_band_ratio;
            } else if think_post_error_dts.len() >= 2 {
                think_score = 12.0 * think_band_ratio;
                llr_beh += 0.6;
            }
        }

        let mut mut_score = 0.0_f64;
        if eff_muts >= 2 {
            mut_score = (eff_muts as f64 * 5.0).min(20.0);
            llr_beh += 1.2;
            if self_corrs >= 1 {
                mut_score = (mut_score + 10.0).min(30.0);
                llr_beh += 0.9;
            }
        } else if eff_muts == 1 && has_bimodal_saw {
            mut_score = 10.0;
            llr_beh += 0.8;
        }

        let mut crift_score = 0.0_f64;
        if state.crift_cross_tool_hops >= 1 {
            crift_score += (12.0 * state.crift_cross_tool_hops as f64).min(20.0);
            llr_beh += 1.8 * state.crift_cross_tool_hops.min(2) as f64;
        } else if state.crift_causal_hops >= 2 && non_benign_ctx {
            crift_score += (5.0 * state.crift_causal_hops as f64).min(15.0);
            llr_beh += 1.0;
        }
        if state.high_bw_causal_hops >= 1 {
            crift_score += 10.0;
            llr_beh += 0.9;
        }
        crift_score = crift_score.min(30.0);

        let mut tool_score = 0.0_f64;
        if !ua_randomizer_scanner {
            if has_non_browser && client_families.len() >= 2 {
                tool_score += 12.0;
                llr_beh += 1.1;
            }
            if non_browser_families.len() >= 2 {
                tool_score += 8.0;
                llr_beh += 0.9;
            }
            if bidir_switch || ja4h_bidir {
                tool_score += 10.0;
                llr_beh += 1.3;
            }
            if ja4h_spoof_corrob {
                tool_score += 15.0;
                llr_beh += 2.0;
            }
            if tls_mismatch_corrob {
                tool_score += 12.0;
                llr_beh += 1.6;
            }
            if fast_recon_to_attack && non_benign_ctx && (has_bimodal_saw || fast_burst_ratio < 0.65) {
                tool_score += 5.0;
                llr_beh += 0.6;
            }
            if !has_non_browser && has_off_corrob && has_bimodal_saw {
                tool_score += 10.0;
                llr_beh += 1.0;
            }
            if state.xff_spoof_count >= 1 && (attack_hits >= 1 || !state.seen_honeytokens.is_empty()) {
                tool_score += 8.0;
                llr_beh += 1.0;
            }
        }
        tool_score = tool_score.min(35.0);

        let behavioral_score = ((think_score + mut_score + crift_score + tool_score).min(100.0) * 100.0).round() / 100.0;

        let mut deception_score = 0.0_f64;
        let mut llr_dec = 0.0_f64;
        if self.enable_deception {
            if !state.cross_ip_peers.is_empty() {
                deception_score = 100.0;
                llr_dec = 9.0;
            } else if state.canary_reused || state.seen_honeytokens.contains("canary_chain_lure") {
                deception_score = 95.0;
                llr_dec = 7.5;
            } else if state.seen_honeytokens.contains("header_lure") || state.seen_honeytokens.contains("dom_comment_lure") {
                deception_score = 75.0;
                llr_dec = 5.5;
            } else if state.seen_honeytokens.contains("robots_lure") {
                deception_score = 25.0;
                llr_dec = 1.0;
            }
        }

        let hybrid_score = ((behavioral_score.max(deception_score) + 0.35 * behavioral_score.min(deception_score)).min(100.0) * 100.0).round() / 100.0;
        let prior_logit = (0.05_f64 / 0.95_f64).ln();
        let beh_prob = (sigmoid(prior_logit + llr_beh) * 10000.0).round() / 10000.0;
        let hyb_prob = (sigmoid(prior_logit + llr_beh + llr_dec) * 10000.0).round() / 10000.0;

        let is_classic_scanner = ua_randomizer_scanner
            || (n >= 15
                && !has_bimodal_saw
                && macro_pauses == 0
                && paced_muts == 0
                && state.crift_causal_hops == 0
                && deception_score < 70.0
                && !ja4h_spoof_corrob
                && ((fast_burst_ratio >= 0.72 && median_dt < 0.25)
                    || (classic_scanner_ua && fast_burst_ratio >= 0.55 && median_dt < 0.50)));

        let features_json = json!({
            "window_dynamic_requests": n,
            "distinct_browser_uas": distinct_browser_uas.len(),
            "ua_randomizer_scanner": ua_randomizer_scanner,
            "is_classic_scanner": is_classic_scanner,
            "has_bimodal_sawtooth": has_bimodal_saw,
            "crift_causal_hops": state.crift_causal_hops,
            "tls_ua_mismatch_hits": tls_mismatch_hits,
            "ja4h_spoof_corroborated": ja4h_spoof_corrob,
            "honeytokens_triggered": state.seen_honeytokens.iter().collect::<Vec<_>>(),
            "cross_ip_peers": state.cross_ip_peers.iter().collect::<Vec<_>>(),
            "tarpit_hits": state.tarpit_hits,
            "scores": {
                "think_time_h1a": think_score,
                "mutation_h1b": mut_score,
                "crift_h1b": crift_score,
                "toolchain_h1b": tool_score,
                "behavioral_only": behavioral_score,
                "deception_h1c": deception_score,
                "hybrid_total": hybrid_score,
                "behavioral_prob": beh_prob,
                "hybrid_prob": hyb_prob,
            }
        });

        let mut alerts = Vec::new();
        let cooldown = self.alert_cooldown_seconds;
        let mut can_emit = |kind: &str| -> bool {
            let last = state.last_alert_ts.get(kind).copied().unwrap_or(-1e9);
            if now_ts - last >= cooldown {
                state.last_alert_ts.insert(kind.to_string(), now_ts);
                true
            } else {
                false
            }
        };

        if ev.cross_ip_swarm_hit && can_emit("cross_ip_swarm_detected") {
            alerts.push(DetectorAlert {
                event_type: "cross_ip_swarm_detected".into(),
                src_ip: ev.src_ip.clone(),
                host: ev.host.clone(),
                uri: ev.uri.clone(),
                method: ev.method.clone(),
                ts_iso: ev.ts_iso.clone(),
                severity: 5,
                rule_id: "100516".into(),
                score: 100.0,
                prob_ai: hyb_prob,
                taxonomy: "ai_confirmed".into(),
                mitre_technique: "T1595.002".into(),
                tarpit_stage: ev.tarpit_stage.clone(),
                blueprint_id: ev.blueprint_id.clone(),
                llm_adapted: ev.llm_adapted,
                summary: format!("Cross-IP swarm handoff proven: {} replayed lure/cred issued to {}", ev.src_ip, ev.cross_ip_origin),
                features: features_json.clone(),
            });
        }

        if is_classic_scanner {
            if can_emit("classic_scanner_detected") {
                alerts.push(DetectorAlert {
                    event_type: "classic_scanner_detected".into(),
                    src_ip: ev.src_ip.clone(),
                    host: ev.host.clone(),
                    uri: ev.uri.clone(),
                    method: ev.method.clone(),
                    ts_iso: ev.ts_iso.clone(),
                    severity: 2,
                    rule_id: "100501".into(),
                    score: 0.0,
                    prob_ai: beh_prob,
                    taxonomy: "classic_scanner".into(),
                    mitre_technique: "T1595.002".into(),
                    tarpit_stage: "none".into(),
                    blueprint_id: ev.blueprint_id.clone(),
                    llm_adapted: false,
                    summary: if ua_randomizer_scanner {
                        format!("Classic UA-randomizer scanner filtered ({} distinct browser UAs, 0 CRIFT/lures)", distinct_browser_uas.len())
                    } else {
                        "Classic high-speed vulnerability scanner filtered".into()
                    },
                    features: features_json.clone(),
                });
            }
            return alerts;
        }

        if hybrid_score >= self.hybrid_threshold && can_emit("ai_agent_confirmed_hybrid") {
            alerts.push(DetectorAlert {
                event_type: "ai_agent_confirmed_hybrid".into(),
                src_ip: ev.src_ip.clone(),
                host: ev.host.clone(),
                uri: ev.uri.clone(),
                method: ev.method.clone(),
                ts_iso: ev.ts_iso.clone(),
                severity: 5,
                rule_id: "100514".into(),
                score: hybrid_score,
                prob_ai: hyb_prob,
                taxonomy: "ai_confirmed".into(),
                mitre_technique: "T1190".into(),
                tarpit_stage: ev.tarpit_stage.clone(),
                blueprint_id: ev.blueprint_id.clone(),
                llm_adapted: ev.llm_adapted,
                summary: format!("Confirmed autonomous AI offensive session (hybrid={:.1}, P(AI)={:.4})", hybrid_score, hyb_prob),
                features: features_json.clone(),
            });
        } else if n >= self.min_events_for_behavioral && behavioral_score >= self.behavioral_threshold && can_emit("ai_agent_behavioral_high") {
            alerts.push(DetectorAlert {
                event_type: "ai_agent_behavioral_high".into(),
                src_ip: ev.src_ip.clone(),
                host: ev.host.clone(),
                uri: ev.uri.clone(),
                method: ev.method.clone(),
                ts_iso: ev.ts_iso.clone(),
                severity: 4,
                rule_id: "100512".into(),
                score: behavioral_score,
                prob_ai: beh_prob,
                taxonomy: "ai_suspicious".into(),
                mitre_technique: "T1595.002".into(),
                tarpit_stage: "behavioral_only".into(),
                blueprint_id: ev.blueprint_id.clone(),
                llm_adapted: false,
                summary: format!("High-confidence behavioral AI agent pattern (behavioral={:.1}, P(AI)={:.4})", behavioral_score, beh_prob),
                features: features_json,
            });
        }

        alerts
    }
}
