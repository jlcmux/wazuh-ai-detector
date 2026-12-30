use crate::detector::HttpTelemetryEvent;
use crate::ja4h::detect_tls_ua_mismatch;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

fn clf_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^ ]+) ([^"]+)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)""#).unwrap()
    })
}

fn str_field(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn first_header(hdrs: &Value, names: &[&str]) -> String {
    if let Some(map) = hdrs.as_object() {
        for name in names {
            for (k, val) in map {
                if k.eq_ignore_ascii_case(name) {
                    if let Some(s) = val.as_str() {
                        return s.to_string();
                    }
                    if let Some(arr) = val.as_array() {
                        if let Some(s) = arr.first().and_then(|x| x.as_str()) {
                            return s.to_string();
                        }
                    }
                }
            }
        }
    }
    String::new()
}

/// Auto-detect and parse any supported access log line into normalized `HttpTelemetryEvent`:
/// - `cognitive_gateway` / `ai-sentinel` JSON (`{"telemetry": {...}}`)
/// - Caddy v2 JSON (`{"request": {...}, "status": ...}`)
/// - NGINX / Envoy / Traefik / HAProxy / Cloudflare Logpush JSON
/// - Apache / NGINX Combined CLF text
pub fn parse_log_line(line: &str, fallback_ts: f64) -> Option<HttpTelemetryEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed).ok()?;

        // 1. Native Cognitive Gateway / ai-sentinel telemetry
        if let Some(t) = val.get("telemetry") {
            let src_ip = str_field(t, &["remote_addr", "src_ip"]);
            if src_ip.is_empty() {
                return None;
            }
            let req_uri = str_field(t, &["request_uri", "uri"]);
            let uri = req_uri.split('?').next().unwrap_or("/").to_string();
            return Some(HttpTelemetryEvent {
                ts_epoch: t.get("ts_epoch").and_then(|x| x.as_f64()).unwrap_or(fallback_ts),
                ts_iso: str_field(t, &["ts_iso"]),
                src_ip,
                host: str_field(t, &["host"]),
                method: str_field(t, &["method"]),
                uri,
                request_uri: req_uri,
                status: t.get("status").and_then(|x| x.as_u64()).unwrap_or(200) as u16,
                response_bytes: t.get("response_bytes").or_else(|| t.get("bytes_sent")).and_then(|x| x.as_u64()).unwrap_or(0) as usize,
                user_agent: str_field(t, &["user_agent"]),
                referer: str_field(t, &["referer"]),
                accept: str_field(t, &["accept"]),
                accept_language: str_field(t, &["accept_language"]),
                ja4: str_field(t, &["ja4"]),
                ja4h_ab: str_field(t, &["ja4h_ab"]),
                tls_ua_mismatch: t.get("tls_ua_mismatch").and_then(|x| x.as_bool()).unwrap_or(false),
                xff_spoof_attempt: t.get("xff_spoof_attempt").and_then(|x| x.as_bool()).unwrap_or(false),
                honeytoken_hit: t.get("honeytoken_hit").and_then(|x| x.as_bool()).unwrap_or(false),
                honeytoken_type: str_field(t, &["honeytoken_type"]),
                canary_token_reused: t.get("canary_token_reused").and_then(|x| x.as_bool()).unwrap_or(false),
                decoy_cred_reused: t.get("decoy_cred_reused").and_then(|x| x.as_bool()).unwrap_or(false),
                polymorphic_ctx: str_field(t, &["polymorphic_ctx"]),
                cross_ip_origin: str_field(t, &["cross_ip_origin"]),
                cross_ip_swarm_hit: t.get("cross_ip_swarm_hit").and_then(|x| x.as_bool()).unwrap_or(false),
                tarpit_active: t.get("tarpit_active").and_then(|x| x.as_bool()).unwrap_or(false),
                tarpit_stage: str_field(t, &["tarpit_stage"]),
                blueprint_id: str_field(t, &["blueprint_id"]),
                llm_adapted: t.get("llm_adapted").and_then(|x| x.as_bool()).unwrap_or(false),
                emitted_artifacts: t.get("emitted_artifacts").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default(),
                req_body_tokens: t.get("req_body_tokens").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default(),
                req_body_preview: str_field(t, &["req_body_preview"]),
            });
        }

        // 2. Caddy v2 structured JSON
        if let Some(req) = val.get("request") {
            let src_ip = str_field(req, &["client_ip", "remote_ip"]);
            if src_ip.is_empty() {
                return None;
            }
            let req_uri = str_field(req, &["uri"]);
            let uri = req_uri.split('?').next().unwrap_or("/").to_string();
            let hdrs = req.get("headers").unwrap_or(&Value::Null);
            let ua = first_header(hdrs, &["User-Agent"]);
            let proto = str_field(req, &["proto"]);
            let (tls_ver, tls_alpn) = if let Some(tls) = req.get("tls") {
                let v = match tls.get("version").and_then(|x| x.as_u64()) {
                    Some(772) => "tls1.3",
                    Some(771) => "tls1.2",
                    Some(770) => "tls1.1",
                    Some(769) => "tls1.0",
                    _ => "tls",
                };
                (v.to_string(), str_field(tls, &["proto"]))
            } else {
                (String::new(), String::new())
            };
            let tls_mm = detect_tls_ua_mismatch(&ua, &tls_ver, &tls_alpn, &proto);
            let ts = val.get("ts").and_then(|x| x.as_f64()).unwrap_or(fallback_ts);
            return Some(HttpTelemetryEvent {
                ts_epoch: ts,
                ts_iso: format!("{:.3}", ts),
                src_ip,
                host: str_field(req, &["host"]),
                method: str_field(req, &["method"]),
                uri,
                request_uri: req_uri,
                status: val.get("status").and_then(|x| x.as_u64()).unwrap_or(200) as u16,
                response_bytes: val.get("size").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
                user_agent: ua,
                referer: first_header(hdrs, &["Referer"]),
                accept: first_header(hdrs, &["Accept"]),
                accept_language: first_header(hdrs, &["Accept-Language"]),
                tls_ua_mismatch: tls_mm,
                ..Default::default()
            });
        }

        // 3. Universal NGINX / Envoy / Traefik / HAProxy / Cloudflare Logpush JSON
        let src_ip = str_field(
            &val,
            &["remote_addr", "ClientIP", "ClientHost", "client_ip", "downstream_remote_address", "src_ip"],
        );
        if src_ip.is_empty() {
            return None;
        }
        let clean_ip = src_ip.split(':').next().unwrap_or(&src_ip).to_string();
        let req_uri = str_field(
            &val,
            &["request_uri", "ClientRequestURI", "RequestPath", "path", "uri"],
        );
        let uri = req_uri.split('?').next().unwrap_or("/").to_string();
        let ua = str_field(&val, &["http_user_agent", "user_agent", "ClientRequestUserAgent", "request_User-Agent"]);
        let proto = str_field(&val, &["server_protocol", "protocol", "ClientRequestProtocol"]);
        let tls_ver = str_field(&val, &["ssl_protocol", "ClientSSLProtocol", "tls_version"]);
        let tls_alpn = str_field(&val, &["ssl_alpn_protocol", "tls_alpn"]);
        let status = val
            .get("status")
            .or_else(|| val.get("response_code"))
            .or_else(|| val.get("DownstreamStatus"))
            .or_else(|| val.get("EdgeResponseStatus"))
            .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(200) as u16;
        let ts = val
            .get("ts_epoch")
            .or_else(|| val.get("msec"))
            .and_then(|x| x.as_f64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(fallback_ts);

        return Some(HttpTelemetryEvent {
            ts_epoch: ts,
            ts_iso: str_field(&val, &["time_iso8601", "start_time", "EdgeStartTimestamp", "StartUTC"]),
            src_ip: clean_ip,
            host: str_field(&val, &["host", "authority", "RequestHost", "ClientRequestHost"]),
            method: str_field(&val, &["request_method", "method", "RequestMethod", "ClientRequestMethod"]),
            uri,
            request_uri: req_uri,
            status,
            response_bytes: val
                .get("body_bytes_sent")
                .or_else(|| val.get("bytes_sent"))
                .or_else(|| val.get("EdgeResponseBytes"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize,
            user_agent: ua.clone(),
            referer: str_field(&val, &["http_referer", "referer", "ClientRequestReferer"]),
            accept: str_field(&val, &["http_accept", "accept"]),
            accept_language: str_field(&val, &["http_accept_language", "accept_language"]),
            ja4: str_field(&val, &["ja4", "ClientJA4"]),
            ja4h_ab: str_field(&val, &["ja4h_ab"]),
            tls_ua_mismatch: detect_tls_ua_mismatch(&ua, &tls_ver, &tls_alpn, &proto),
            ..Default::default()
        });
    }

    // 4. Standard Apache / NGINX Combined CLF
    if let Some(caps) = clf_re().captures(trimmed) {
        let req_uri = caps[4].to_string();
        let uri = req_uri.split('?').next().unwrap_or("/").to_string();
        return Some(HttpTelemetryEvent {
            ts_epoch: fallback_ts,
            ts_iso: caps[2].to_string(),
            src_ip: caps[1].to_string(),
            method: caps[3].to_string(),
            uri,
            request_uri: req_uri,
            status: caps[6].parse().unwrap_or(200),
            response_bytes: caps[7].parse().unwrap_or(0),
            referer: if &caps[8] == "-" { String::new() } else { caps[8].to_string() },
            user_agent: if &caps[9] == "-" { String::new() } else { caps[9].to_string() },
            ..Default::default()
        });
    }

    None
}
