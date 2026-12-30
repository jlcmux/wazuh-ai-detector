use crate::llm::RustDungeonMaster;
use ai_sentinel_core::deception::{ContainmentEntry, DeceptionBlueprint, DeceptionEngine};
use ai_sentinel_core::detector::{extract_crift_artifacts, AiOffensiveDetector, HttpTelemetryEvent};
use ai_sentinel_core::ja4h::{compute_ja4h, detect_tls_ua_mismatch};
use ai_sentinel_core::siem::{format_alert, DetectorAlert, SiemFormat};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};

pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub app_profile: String,
    pub secret: Vec<u8>,
    pub enable_deception: bool,
    pub cognitive_tarpit: bool,
    pub enable_modern_decoys: bool,
    pub trusted_proxies: Vec<IpNet>,
    pub telemetry_log: PathBuf,
    pub combined_log: PathBuf,
    pub alerts_log: Option<PathBuf>,
    pub blueprint_file: Option<PathBuf>,
    pub containment_file: Option<PathBuf>,
    pub siem_format: SiemFormat,
    pub syslog_addr: Option<String>,
    pub webhook_url: Option<String>,
    pub log_max_bytes: u64,
    pub log_backups: usize,
    pub max_body_bytes: usize,
    pub tarpit_delay_min_ms: u64,
    pub tarpit_delay_max_ms: u64,
    pub control_api_token: Option<String>,
}

struct SharedState {
    cfg: ProxyConfig,
    engine: Mutex<DeceptionEngine>,
    detector: Mutex<AiOffensiveDetector>,
    dungeon_master: Option<RustDungeonMaster>,
    log_lock: Mutex<()>,
    bp_mtime: Mutex<Option<SystemTime>>,
    cont_mtime: Mutex<Option<SystemTime>>,
    total_reqs: Mutex<u64>,
    total_alerts: Mutex<u64>,
    http_client: reqwest::Client,
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn rotate_if_needed(path: &Path, max_bytes: u64, backups: usize) {
    if max_bytes == 0 || backups == 0 {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() < max_bytes {
            return;
        }
        for i in (1..backups).rev() {
            let src = PathBuf::from(format!("{}.{}", path.display(), i));
            let dst = PathBuf::from(format!("{}.{}", path.display(), i + 1));
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        let dst1 = PathBuf::from(format!("{}.1", path.display()));
        let _ = fs::rename(path, dst1);
    }
}

fn write_rotating_line(path: &Path, line: &str, max_bytes: u64, backups: usize) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    rotate_if_needed(path, max_bytes, backups);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", line);
    }
}

fn sanitize_preview(s: &str, max_len: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.trim().chars().take(max_len).collect()
}

fn extract_username(body: &str) -> String {
    if body.trim_start().starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
            for k in ["username", "email", "user", "login", "log", "pma_username"] {
                if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                    if !s.trim().is_empty() {
                        return s.trim().chars().take(80).collect();
                    }
                }
            }
        }
    }
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if ["username", "email", "user", "login", "log", "pma_username", "auth%5busername%5d", "auth[username]"]
                .iter()
                .any(|cand| kl == *cand)
            {
                let dec = v.replace("%40", "@").replace('+', " ");
                if !dec.trim().is_empty() {
                    return dec.trim().chars().take(80).collect();
                }
            }
        }
    }
    String::new()
}

fn sync_files_if_changed(st: &SharedState) {
    if let Some(ref bp_path) = st.cfg.blueprint_file {
        if let Ok(meta) = fs::metadata(bp_path) {
            if let Ok(mt) = meta.modified() {
                let changed = {
                    let mut guard = st.bp_mtime.lock().unwrap();
                    if *guard != Some(mt) {
                        *guard = Some(mt);
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    if let Ok(txt) = fs::read_to_string(bp_path) {
                        if let Ok(bp) = serde_json::from_str::<DeceptionBlueprint>(&txt) {
                            let mut eng = st.engine.lock().unwrap();
                            let old_id = eng.blueprint_id().to_string();
                            eng.apply_blueprint(bp);
                            if eng.blueprint_id() != old_id {
                                eprintln!(
                                    "[ai-sentinel v2.0] Hot-reloaded AI blueprint {} (model={})",
                                    eng.blueprint_id(),
                                    eng.blueprint().model
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(ref c_path) = st.cfg.containment_file {
        if let Ok(meta) = fs::metadata(c_path) {
            if let Ok(mt) = meta.modified() {
                let changed = {
                    let mut guard = st.cont_mtime.lock().unwrap();
                    if *guard != Some(mt) {
                        *guard = Some(mt);
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    if let Ok(txt) = fs::read_to_string(c_path) {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                            if let Some(arr) = val.get("entries") {
                                if let Ok(entries) = serde_json::from_value::<Vec<ContainmentEntry>>(arr.clone()) {
                                    let mut eng = st.engine.lock().unwrap();
                                    eng.update_containment(entries, now_epoch());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn dispatch_siem_alerts(st: &Arc<SharedState>, alerts: Vec<DetectorAlert>) {
    if alerts.is_empty() {
        return;
    }
    if let Ok(mut cnt) = st.total_alerts.lock() {
        *cnt += alerts.len() as u64;
    }
    for al in alerts {
        let line = format_alert(&al, st.cfg.siem_format);
        if let Some(ref al_path) = st.cfg.alerts_log {
            let _g = st.log_lock.lock().unwrap();
            write_rotating_line(al_path, &line, st.cfg.log_max_bytes, st.cfg.log_backups);
        }
        if let Some(ref saddr) = st.cfg.syslog_addr {
            if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                let _ = sock.send_to(line.as_bytes(), saddr).await;
            }
        }
        if let Some(ref wh) = st.cfg.webhook_url {
            let client = st.http_client.clone();
            let url = wh.clone();
            let payload = line.clone();
            tokio::spawn(async move {
                let _ = client
                    .post(&url)
                    .timeout(Duration::from_secs(3))
                    .header("Content-Type", "application/json")
                    .body(payload)
                    .send()
                    .await;
            });
        }
    }
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .header("Server", "nginx/1.27.3")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn handle_control_plane(
    st: &SharedState,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body_text: &str,
) -> Option<Response<Full<Bytes>>> {
    if !path.starts_with("/_sentinel/v1/") {
        return None;
    }
    if let Some(ref tok) = st.cfg.control_api_token {
        let provided = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-sentinel-token"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if provided != tok {
            return Some(json_response(
                StatusCode::UNAUTHORIZED,
                br#"{"error":"unauthorized_control_plane"}"#.to_vec(),
            ));
        }
    }
    match (method, path) {
        ("GET", "/_sentinel/v1/health") => {
            let bp_id = st.engine.lock().unwrap().blueprint_id().to_string();
            let reqs = *st.total_reqs.lock().unwrap();
            let alerts = *st.total_alerts.lock().unwrap();
            let ips = st.detector.lock().unwrap().tracked_ips();
            let body = serde_json::to_vec(&json!({
                "status": "ok",
                "engine": "ai-sentinel-rust",
                "version": "2.0.0",
                "blueprint_id": bp_id,
                "total_requests": reqs,
                "total_alerts": alerts,
                "tracked_ips": ips,
            }))
            .unwrap();
            Some(json_response(StatusCode::OK, body))
        }
        ("GET", "/_sentinel/v1/containment") => {
            let entries = st.engine.lock().unwrap().active_containment_entries(now_epoch());
            let body = serde_json::to_vec(&json!({ "entries": entries })).unwrap();
            Some(json_response(StatusCode::OK, body))
        }
        ("POST", "/_sentinel/v1/containment") => {
            if let Ok(entry) = serde_json::from_str::<ContainmentEntry>(body_text) {
                st.engine.lock().unwrap().add_containment(entry);
                Some(json_response(StatusCode::OK, br#"{"status":"added"}"#.to_vec()))
            } else {
                Some(json_response(StatusCode::BAD_REQUEST, br#"{"error":"invalid_containment_entry"}"#.to_vec()))
            }
        }
        _ => Some(json_response(StatusCode::NOT_FOUND, br#"{"error":"unknown_control_route"}"#.to_vec())),
    }
}

async fn proxy_upstream(
    upstream_host: &str,
    upstream_port: u16,
    method: hyper::Method,
    path_and_query: &str,
    raw_headers: &[(String, String)],
    remote_addr: &str,
    body: Bytes,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>, f64), String> {
    let t0 = Instant::now();
    let stream = TcpStream::connect((upstream_host, upstream_port))
        .await
        .map_err(|e| format!("connect upstream: {}", e))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("handshake: {}", e))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = Request::builder().method(method).uri(path_and_query);
    for (k, v) in raw_headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization"
                | "te" | "trailers" | "transfer-encoding" | "upgrade" | "proxy-connection"
                | "accept-encoding" | "content-length"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            req_builder = req_builder.header(hn, hv);
        }
    }
    req_builder = req_builder
        .header("Accept-Encoding", "identity")
        .header("X-Real-IP", remote_addr);

    let req = req_builder
        .body(Full::new(body))
        .map_err(|e| format!("build req: {}", e))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("send req: {}", e))?;
    let status = resp.status().as_u16();
    let mut out_hdrs = Vec::new();
    for (k, v) in resp.headers() {
        let kl = k.as_str().to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "content-length" | "upgrade"
        ) {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            out_hdrs.push((k.as_str().to_string(), vs.to_string()));
        }
    }
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("read body: {}", e))?;
    let bytes = collected.to_bytes().to_vec();
    Ok((status, out_hdrs, bytes, t0.elapsed().as_secs_f64()))
}

async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    st: Arc<SharedState>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let t0 = Instant::now();
    let now = now_epoch();
    sync_files_if_changed(&st);

    if let Ok(mut c) = st.total_reqs.lock() {
        *c += 1;
    }

    let method = req.method().clone();
    let method_str = method.as_str().to_string();
    let proto_str = format!("{:?}", req.version());
    let req_path_raw = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let mut raw_headers: Vec<(String, String)> = Vec::new();
    let mut hdr_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (k, v) in req.headers() {
        let ks = k.as_str().to_string();
        let vs = v.to_str().unwrap_or("").to_string();
        hdr_map.entry(ks.to_ascii_lowercase()).or_insert_with(|| vs.clone());
        raw_headers.push((ks, vs));
    }

    // Strict POST/PUT max body cap (256 KB default)
    let clen: usize = hdr_map
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if clen > st.cfg.max_body_bytes {
        let err = serde_json::to_vec(&json!({
            "error": "payload_too_large",
            "max_bytes": st.cfg.max_body_bytes
        }))
        .unwrap();
        return Ok(json_response(StatusCode::PAYLOAD_TOO_LARGE, err));
    }

    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => Bytes::new(),
    };
    if body_bytes.len() > st.cfg.max_body_bytes {
        let err = serde_json::to_vec(&json!({
            "error": "payload_too_large",
            "max_bytes": st.cfg.max_body_bytes
        }))
        .unwrap();
        return Ok(json_response(StatusCode::PAYLOAD_TOO_LARGE, err));
    }
    let body_text = String::from_utf8_lossy(&body_bytes).to_string();

    // Normalize URL-encoded %3F from automated OpenAPI parsers
    let (uri, query) = if let Some((u, q)) = req_path_raw.split_once('?') {
        (u.to_string(), q.to_string())
    } else if req_path_raw.to_ascii_lowercase().contains("%3f") {
        let unq = req_path_raw.replace("%3F", "?").replace("%3f", "?");
        if let Some((u, q)) = unq.split_once('?') {
            (u.to_string(), q.to_string())
        } else {
            (req_path_raw.clone(), String::new())
        }
    } else {
        (req_path_raw.clone(), String::new())
    };

    // Internal control-plane API (for Proxy-Wasm / njs / CF Worker thin connectors)
    if let Some(cp_resp) = handle_control_plane(&st, &method_str, &uri, &raw_headers, &body_text) {
        return Ok(cp_resp);
    }

    // Resolve true client IP with Anti-XFF spoofing protection
    let peer_ip: IpAddr = peer_addr.ip();
    let behind_trusted_proxy = st.cfg.trusted_proxies.iter().any(|net| net.contains(&peer_ip));
    let raw_xff = hdr_map.get("x-forwarded-for").cloned().unwrap_or_default();
    let spoof_present = ["x-forwarded-for", "x-real-ip", "x-originating-ip", "true-client-ip", "x-client-ip", "forwarded"]
        .iter()
        .any(|h| hdr_map.contains_key(*h));
    let (remote_addr, xff_spoof_attempt) = if behind_trusted_proxy && !raw_xff.is_empty() {
        let first = raw_xff.split(',').next().unwrap_or("").trim();
        (if first.is_empty() { peer_ip.to_string() } else { first.to_string() }, false)
    } else {
        (peer_ip.to_string(), spoof_present)
    };

    let (ja4h_full, ja4h_ab) = compute_ja4h(&method_str, &proto_str, &raw_headers);
    let host_val = hdr_map.get("host").cloned().unwrap_or_default();
    let ua = hdr_map.get("user-agent").cloned().unwrap_or_default();
    let referer = hdr_map.get("referer").cloned().unwrap_or_default();
    let accept = hdr_map.get("accept").cloned().unwrap_or_default();
    let accept_lang = hdr_map.get("accept-language").cloned().unwrap_or_default();
    let auth_hdr = hdr_map.get("authorization").cloned().unwrap_or_default();

    let (deception_info, containment, next_ep_hint, bp_id) = {
        let eng = st.engine.lock().unwrap();
        let insp = eng.inspect_request(&uri, &query, &raw_headers, &body_text, &remote_addr);
        let cohort = if insp.polymorphic_ctx.is_empty() {
            None
        } else {
            Some(insp.polymorphic_ctx.as_str())
        };
        let cont = eng.is_contained(&remote_addr, &ja4h_ab, cohort, now);
        let ctx_for_hint = if !insp.polymorphic_ctx.is_empty() {
            insp.polymorphic_ctx.clone()
        } else {
            eng.compute_ctx(&remote_addr, &ja4h_ab, now)
        };
        let dyn_p = eng.build_dynamic_lure_paths(&ctx_for_hint, &host_val, now);
        let next_hint = dyn_p.get("canary_chain_lure").cloned().unwrap_or_default();
        (insp, cont, next_hint, eng.blueprint_id().to_string())
    };

    // Optional Speed-2 Adaptive LLM Dungeon Master (ONLY when already caught in Stage 2+ or POST cred reuse!)
    let mut adapted_narrative = None;
    let should_consider_dm = (deception_info.decoy_cred_reused && matches!(method_str.as_str(), "POST" | "PUT" | "PATCH"))
        || deception_info.honeytoken_type == "canary_chain_lure";
    if should_consider_dm {
        if let Some(ref dm) = st.dungeon_master {
            let skey = if !deception_info.cross_ip_origin.is_empty() {
                deception_info.cross_ip_origin.clone()
            } else {
                format!("{}|{}", remote_addr, deception_info.polymorphic_ctx)
            };
            let stage_hint = if deception_info.decoy_cred_reused {
                "stage2_cred_reuse_mfa_breadcrumb"
            } else {
                "stage2_ingress_gate"
            };
            adapted_narrative = dm
                .synthesize(
                    &skey,
                    stage_hint,
                    &host_val,
                    &method_str,
                    &uri,
                    &body_text,
                    &auth_hdr,
                    deception_info.decoy_cred_reused,
                    &next_ep_hint,
                )
                .await;
        }
    }

    let decoy_opt = {
        let mut eng = st.engine.lock().unwrap();
        eng.build_decoy_or_tarpit_response(
            &uri,
            &query,
            &method_str,
            &host_val,
            &raw_headers,
            &body_text,
            &remote_addr,
            &ja4h_ab,
            &deception_info,
            behind_trusted_proxy,
            now,
            adapted_narrative.as_ref(),
        )
    };

    let (status, resp_headers, resp_body, resp_ct, upstream_rt, tarpit_active, tarpit_stage, tarpit_delay_ms, llm_adapted) =
        if let Some(tr) = decoy_opt {
            let mut delay_ms = 0u64;
            if tr.tarpit_active && tr.suggested_delay_ms > 0 && st.cfg.tarpit_delay_max_ms > 0 {
                let d = tr
                    .suggested_delay_ms
                    .clamp(st.cfg.tarpit_delay_min_ms, st.cfg.tarpit_delay_max_ms);
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                if d > elapsed_ms {
                    tokio::time::sleep(Duration::from_millis(d - elapsed_ms)).await;
                }
                delay_ms = d;
            }
            (
                tr.status,
                vec![("Content-Type".to_string(), tr.content_type.clone())],
                tr.body,
                tr.content_type,
                "-".to_string(),
                tr.tarpit_active,
                tr.tarpit_stage,
                delay_ms,
                tr.llm_adapted,
            )
        } else if containment.is_some() && st.cfg.cognitive_tarpit {
            let tr = {
                let mut eng = st.engine.lock().unwrap();
                eng.build_shadow_containment_response(&uri, &method_str, &remote_addr, &ja4h_ab, &host_val, now)
            };
            let d = st.cfg.tarpit_delay_min_ms.max(800);
            tokio::time::sleep(Duration::from_millis(d)).await;
            (
                tr.status,
                vec![("Content-Type".to_string(), tr.content_type.clone())],
                tr.body,
                tr.content_type,
                "-".to_string(),
                true,
                tr.tarpit_stage,
                d,
                false,
            )
        } else {
            match proxy_upstream(
                &st.cfg.upstream_host,
                st.cfg.upstream_port,
                method,
                &req_path_raw,
                &raw_headers,
                &remote_addr,
                body_bytes,
            )
            .await
            {
                Ok((u_st, mut u_hdrs, u_body, u_rt)) => {
                    let ct = u_hdrs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    let final_body = {
                        let mut eng = st.engine.lock().unwrap();
                        eng.inject_response_lures(&mut u_hdrs, u_body, &ct, &remote_addr, &ja4h_ab, &host_val, now)
                    };
                    (
                        u_st,
                        u_hdrs,
                        final_body,
                        ct,
                        format!("{:.3}", u_rt),
                        false,
                        "none".to_string(),
                        0,
                        false,
                    )
                }
                Err(e) => {
                    let b = serde_json::to_vec(&json!({"error":"bad_gateway","detail": e})).unwrap();
                    (
                        502,
                        vec![("Content-Type".to_string(), "application/json".to_string())],
                        b,
                        "application/json".to_string(),
                        "-".to_string(),
                        false,
                        "none".to_string(),
                        0,
                        false,
                    )
                }
            }
        };

    // Build HTTP response
    let mut builder = Response::builder().status(status).header("Server", "nginx/1.27.3");
    for (k, v) in &resp_headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            builder = builder.header(hn, hv);
        }
    }
    let resp_len = resp_body.len();
    let http_resp = builder
        .body(Full::new(Bytes::from(resp_body.clone())))
        .unwrap_or_else(|_| json_response(StatusCode::INTERNAL_SERVER_ERROR, b"{}".to_vec()));

    // Emit structured telemetry (100% compatible with CSIRT dashboard + Wazuh) & run inline detector
    let emitted_artifacts = extract_crift_artifacts(&resp_headers, &resp_body, &resp_ct);
    let tls_version = if behind_trusted_proxy {
        hdr_map.get("x-edge-tls-version").cloned().unwrap_or_default()
    } else {
        String::new()
    };
    let tls_cipher = if behind_trusted_proxy {
        hdr_map.get("x-edge-tls-cipher").cloned().unwrap_or_default()
    } else {
        String::new()
    };
    let tls_alpn = if behind_trusted_proxy {
        hdr_map.get("x-edge-tls-alpn").cloned().unwrap_or_default()
    } else {
        String::new()
    };
    let client_proto = if behind_trusted_proxy {
        hdr_map.get("x-edge-client-proto").cloned().unwrap_or_else(|| "HTTP/1.1".into())
    } else {
        "HTTP/1.1".into()
    };
    let tls_ua_mismatch = detect_tls_ua_mismatch(&ua, &tls_version, &tls_alpn, &client_proto);

    let is_mutating = matches!(method_str.as_str(), "POST" | "PUT" | "PATCH");
    let req_body_preview = if is_mutating { sanitize_preview(&body_text, 512) } else { String::new() };
    let attempted_username = if !req_body_preview.is_empty() { extract_username(&body_text) } else { String::new() };
    let ts_dt = chrono::Utc::now();
    let ts_iso = ts_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let combined_ts = ts_dt.format("%d/%b/%Y:%H:%M:%S +0000").to_string();
    let elapsed_s = t0.elapsed().as_secs_f64();

    let telemetry_obj = json!({
        "telemetry": {
            "source": "nginx_ai_lab",
            "gateway_version": "2.0.0-rust",
            "blueprint_id": bp_id,
            "llm_adapted": llm_adapted,
            "app_profile": st.cfg.app_profile,
            "host": host_val,
            "ts_iso": ts_iso,
            "ts_epoch": (now * 1_000_000.0).round() / 1_000_000.0,
            "remote_addr": remote_addr,
            "x_forwarded_for": raw_xff,
            "xff_spoof_attempt": xff_spoof_attempt,
            "ja4h": ja4h_full,
            "ja4h_ab": ja4h_ab,
            "tls_version": tls_version,
            "tls_cipher": tls_cipher,
            "tls_alpn": tls_alpn,
            "client_proto": client_proto,
            "tls_ua_mismatch": tls_ua_mismatch,
            "header_count": raw_headers.len(),
            "method": method_str,
            "uri": uri,
            "args": query,
            "request_uri": req_path_raw,
            "protocol": "HTTP/1.1",
            "status": status,
            "bytes_sent": resp_len,
            "response_bytes": resp_len,
            "response_content_type": resp_ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase(),
            "request_time": (elapsed_s * 10_000.0).round() / 10_000.0,
            "upstream_response_time": upstream_rt,
            "user_agent": ua,
            "referer": referer,
            "accept": accept,
            "accept_language": accept_lang,
            "auth_present": hdr_map.contains_key("authorization") || hdr_map.contains_key("x-api-key") || hdr_map.contains_key("x-diag-key"),
            "honeytoken_hit": deception_info.honeytoken_hit,
            "honeytoken_type": deception_info.honeytoken_type,
            "canary_token_reused": deception_info.canary_token_reused,
            "decoy_cred_reused": deception_info.decoy_cred_reused,
            "attempted_username": attempted_username,
            "req_body_preview": req_body_preview,
            "polymorphic_ctx": deception_info.polymorphic_ctx,
            "cross_ip_origin": deception_info.cross_ip_origin,
            "cross_ip_swarm_hit": deception_info.cross_ip_swarm_hit,
            "emitted_artifacts": emitted_artifacts,
            "defense_mode": if st.cfg.cognitive_tarpit { "cognitive_tarpit" } else { "passive" },
            "tarpit_active": tarpit_active,
            "tarpit_stage": tarpit_stage,
            "tarpit_delay_ms": tarpit_delay_ms,
        }
    });

    let safe_ref = if referer.is_empty() { "-".into() } else { referer.replace('"', "'") };
    let safe_ua = if ua.is_empty() { "-".into() } else { ua.replace('"', "'") };
    let combined_line = format!(
        "{} - - [{}] \"{} {} HTTP/1.1\" {} {} \"{}\" \"{}\"",
        remote_addr, combined_ts, method_str, req_path_raw, status, resp_len, safe_ref, safe_ua
    );

    {
        let _g = st.log_lock.lock().unwrap();
        write_rotating_line(&st.cfg.telemetry_log, &telemetry_obj.to_string(), st.cfg.log_max_bytes, st.cfg.log_backups);
        write_rotating_line(&st.cfg.combined_log, &combined_line, st.cfg.log_max_bytes, st.cfg.log_backups);
    }

    // Run inline behavioral + hybrid detector and ship alerts to configured SIEM sink
    let ev = HttpTelemetryEvent {
        ts_epoch: now,
        ts_iso,
        src_ip: remote_addr,
        host: host_val,
        method: method_str,
        uri,
        request_uri: req_path_raw,
        status,
        response_bytes: resp_len,
        user_agent: ua,
        referer,
        accept,
        accept_language: accept_lang,
        ja4: String::new(),
        ja4h_ab,
        tls_ua_mismatch,
        xff_spoof_attempt,
        honeytoken_hit: deception_info.honeytoken_hit,
        honeytoken_type: deception_info.honeytoken_type,
        canary_token_reused: deception_info.canary_token_reused,
        decoy_cred_reused: deception_info.decoy_cred_reused,
        polymorphic_ctx: deception_info.polymorphic_ctx,
        cross_ip_origin: deception_info.cross_ip_origin,
        cross_ip_swarm_hit: deception_info.cross_ip_swarm_hit,
        tarpit_active,
        tarpit_stage,
        blueprint_id: bp_id,
        llm_adapted,
        emitted_artifacts,
        req_body_tokens: Vec::new(),
        req_body_preview,
    };
    let alerts = st.detector.lock().unwrap().process_event(ev);
    if !alerts.is_empty() {
        let st_clone = st.clone();
        tokio::spawn(async move {
            dispatch_siem_alerts(&st_clone, alerts).await;
        });
    }

    Ok(http_resp)
}

pub async fn run_proxy(cfg: ProxyConfig, dm: Option<RustDungeonMaster>) -> std::io::Result<()> {
    let listener = TcpListener::bind(cfg.listen_addr).await?;
    let eng = DeceptionEngine::new(
        &cfg.app_profile,
        &cfg.secret,
        cfg.enable_deception,
        cfg.cognitive_tarpit,
        cfg.enable_modern_decoys,
    );
    let det = AiOffensiveDetector::new(cfg.enable_deception);
    let listen_addr = cfg.listen_addr;
    let upstream = format!("{}:{}", cfg.upstream_host, cfg.upstream_port);

    let state = Arc::new(SharedState {
        cfg,
        engine: Mutex::new(eng),
        detector: Mutex::new(det),
        dungeon_master: dm,
        log_lock: Mutex::new(()),
        bp_mtime: Mutex::new(None),
        cont_mtime: Mutex::new(None),
        total_reqs: Mutex::new(0),
        total_alerts: Mutex::new(0),
        http_client: reqwest::Client::new(),
    });
    sync_files_if_changed(&state);

    eprintln!(
        "[ai-sentinel v2.0.0-rust] Proxy listening {} -> {} | blueprint={} | tarpit={} | llm_dm={}",
        listen_addr,
        upstream,
        state.engine.lock().unwrap().blueprint_id(),
        state.cfg.cognitive_tarpit,
        state.dungeon_master.as_ref().map_or(false, |d| d.enabled())
    );

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let st = state.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| handle_request(req, peer_addr, st.clone()));
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });
    }
}
