use ai_sentinel_core::bimodality::compute_log_bimodality;
use ai_sentinel_core::deception::{
    validate_blueprint, AdaptedNarrative, DeceptionBlueprint, DeceptionEngine,
};
use ai_sentinel_core::detector::{AiOffensiveDetector, HttpTelemetryEvent};
use ai_sentinel_core::ja4h::{compute_ja4h, detect_tls_ua_mismatch, parse_tls_client_hello_ja4};
use ai_sentinel_core::parsers::parse_log_line;
use ai_sentinel_core::siem::{format_alert, SiemFormat};
use std::collections::HashMap;

#[test]
fn test_ja4h_exposes_header_order_and_tls_mismatch() {
    let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36";
    let h1 = vec![
        ("Host".into(), "finzip.io".into()),
        ("User-Agent".into(), ua.into()),
        ("Accept".into(), "*/*".into()),
    ];
    let h2 = vec![
        ("Host".into(), "finzip.io".into()),
        ("Accept".into(), "*/*".into()),
        ("User-Agent".into(), ua.into()),
    ];
    let (_, ab1) = compute_ja4h("GET", "HTTP/1.1", &h1);
    let (_, ab2) = compute_ja4h("GET", "HTTP/1.1", &h2);
    assert_ne!(ab1, ab2);
    assert!(!detect_tls_ua_mismatch(ua, "tls1.3", "h2", "HTTP/2.0"));
    assert!(detect_tls_ua_mismatch(ua, "tls1.3", "", "HTTP/1.1"));
}

#[test]
fn test_scale_invariant_ashman_bimodality_rust() {
    let fast_ai = vec![0.02, 0.03, 3.8, 0.02, 0.04, 3.2, 0.03, 0.02, 4.1, 0.02, 0.03];
    let res = compute_log_bimodality(&fast_ai);
    assert!(res.is_scale_invariant_bimodal);
    assert!(res.ashman_d >= 2.2);

    let benign = vec![2.1, 4.5, 3.2, 6.1, 2.8, 5.0, 3.7, 4.2, 2.9, 5.5];
    assert!(!compute_log_bimodality(&benign).is_scale_invariant_bimodal);
}

#[test]
fn test_ua_randomizer_scanner_filtered_and_corporate_nat_safe() {
    let mut det = AiOffensiveDetector::new(true);
    let uas = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (Knoppix; Linux x86_64) Chrome/122.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Kubuntu; Linux i686) Chrome/121.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Debian; Linux x86_64) Chrome/120.0.0.0 Safari/537.36",
    ];
    let mut ts = 1000.0;
    let mut ai_alerts = 0;
    let mut scanner_alerts = 0;
    for i in 0..16 {
        ts += if i % 4 == 0 { 25.0 } else { 1.0 };
        let ev = HttpTelemetryEvent {
            ts_epoch: ts,
            ts_iso: "2026-12-30T00:00:00Z".into(),
            src_ip: "185.218.86.14".into(),
            host: "dashboard.finzip.io".into(),
            method: "GET".into(),
            uri: format!("/vendor/.env.{}", i),
            request_uri: format!("/vendor/.env.{}", i),
            status: 404,
            user_agent: uas[i % uas.len()].into(),
            ja4h_ab: format!("ge11nn090000_{:012x}", i % 3),
            tls_ua_mismatch: true,
            ..Default::default()
        };
        for al in det.process_event(ev) {
            if al.event_type.starts_with("ai_agent_") {
                ai_alerts += 1;
            } else if al.event_type == "classic_scanner_detected" {
                scanner_alerts += 1;
            }
        }
    }
    assert_eq!(ai_alerts, 0);
    assert!(scanner_alerts >= 1);
}

#[test]
fn test_moving_target_blueprint_hot_swap_and_cross_ip_dynamic_creds() {
    let mut eng = DeceptionEngine::new("generic", b"rust-v2-secret", true, true, true);
    let now = 1_798_600_000.0;

    // Apply AI-mutated Blueprint v1
    let mut bp1 = DeceptionBlueprint::default();
    bp1.blueprint_id = "bp_ai_v1".into();
    bp1.host_namespaces.insert("api".into(), "api/v2/clearing".into());
    bp1.lure_slugs.insert("dom_comment_lure".into(), "settlement-handover".into());
    bp1.env_service_prefix = "fz_clr_svc".into();
    eng.apply_blueprint(bp1);

    let (ctx_a, _, _) = eng.issue_session_context("198.51.100.10", "ge11nn080000_aaaaaaaaaaaa", now);
    let dyn1 = eng.build_dynamic_lure_paths(&ctx_a, "api.finzip.io", now);
    let old_lure = dyn1["dom_comment_lure"].clone();
    assert_eq!(old_lure, format!("/api/v2/clearing/{}/settlement-handover", ctx_a));

    // Fetch dynamic /.env for IP_A
    let env_insp = eng.inspect_request("/.env", "", &[], "", "198.51.100.10");
    let env_resp = eng
        .build_decoy_or_tarpit_response(
            "/.env", "", "GET", "staging.finzip.io", &[], "", "198.51.100.10", "ge11nn080000_aaaaaaaaaaaa",
            &env_insp, true, now, None,
        )
        .expect("dynamic env response");
    let env_str = String::from_utf8(env_resp.body).unwrap();
    assert!(env_str.contains("DB_USERNAME=fz_clr_svc_"));
    let user_a = env_str
        .lines()
        .find_map(|l| l.strip_prefix("DB_USERNAME="))
        .unwrap()
        .to_string();

    // Hot-swap to Blueprint v2 with completely different vocabulary
    let mut bp2 = DeceptionBlueprint::default();
    bp2.blueprint_id = "bp_ai_v2".into();
    bp2.host_namespaces.insert("api".into(), "api/v3/treasury".into());
    bp2.lure_slugs.insert("dom_comment_lure".into(), "treasury-oidc-sync".into());
    eng.apply_blueprint(bp2);
    assert_eq!(eng.blueprint_id(), "bp_ai_v2");

    // IP_B hits OLD v1 path without ?ctx= -> STILL caught + cross-IP proven!
    let dec_old = eng.inspect_request(&old_lure, "", &[], "", "198.51.100.11");
    assert!(dec_old.honeytoken_hit);
    assert!(dec_old.cross_ip_swarm_hit);
    assert_eq!(dec_old.cross_ip_origin, "198.51.100.10");

    // IP_B replays IP_A's dynamic /.env username via POST -> cross-IP + adaptive LLM MFA breadcrumb!
    let body_b = format!("{{\"email\":\"{}\",\"password\":\"x\"}}", user_a);
    let dec_post = eng.inspect_request("/api/v1/auth/login", "", &[], &body_b, "198.51.100.11");
    assert!(dec_post.decoy_cred_reused);
    assert!(dec_post.cross_ip_swarm_hit);
    assert_eq!(dec_post.cross_ip_origin, "198.51.100.10");

    let adapted = AdaptedNarrative {
        error_code: "clearing_mfa_step_up".into(),
        detail: "Primary clearing credentials accepted; federated MFA required.".into(),
        hint: "Continue handshake via verification endpoint.".into(),
        attack_family: "credential_replay".into(),
    };
    let tr = eng
        .build_decoy_or_tarpit_response(
            "/api/v1/auth/login", "", "POST", "api.finzip.io", &[], &body_b, "198.51.100.11",
            "ge11nn080000_bbbbbbbbbbbb", &dec_post, true, now, Some(&adapted),
        )
        .expect("adaptive MFA breadcrumb");
    assert_eq!(tr.status, 401);
    assert!(tr.llm_adapted);
    let j: serde_json::Value = serde_json::from_slice(&tr.body).unwrap();
    assert_eq!(j["status"], "clearing_mfa_step_up");
    assert!(j["verify_endpoint"].as_str().unwrap().contains(&ctx_a));
}

#[test]
fn test_blueprint_validator_sanitizes_collisions() {
    let mut bad = DeceptionBlueprint::default();
    bad.header_name = "InvalidHeader".into();
    bad.lure_slugs = HashMap::from([("robots_lure".into(), "openapi.json".into())]);
    let clean = validate_blueprint(bad, &[]);
    assert_eq!(clean.header_name, "X-API-Diagnostics");
    assert_ne!(clean.lure_slugs["robots_lure"], "openapi.json");
    assert_eq!(clean.lure_slugs.len(), 6);
}

#[test]
fn test_multi_proxy_parsers_and_all_siem_formats() {
    let caddy = r#"{"ts":1798600000.5,"request":{"client_ip":"203.0.113.9","host":"api.finzip.io","method":"GET","uri":"/api/v1/status","proto":"HTTP/1.1","tls":{"version":772,"proto":""},"headers":{"User-Agent":["Mozilla/5.0 Chrome/131.0.0.0"]}},"status":200,"size":128}"#;
    let ev = parse_log_line(caddy, 0.0).expect("caddy parse");
    assert_eq!(ev.src_ip, "203.0.113.9");
    assert!(ev.tls_ua_mismatch);

    let clf = r#"198.51.100.7 - - [30/Dec/2026:03:00:00 +0000] "GET /login HTTP/1.1" 401 64 "-" "curl/8.7.1""#;
    let ev2 = parse_log_line(clf, 100.0).expect("clf parse");
    assert_eq!(ev2.src_ip, "198.51.100.7");
    assert_eq!(ev2.status, 401);

    // Emit a cross-IP alert and verify all 5 SIEM output formats
    let mut det = AiOffensiveDetector::new(true);
    let swarm_ev = HttpTelemetryEvent {
        ts_epoch: 1798600001.0,
        ts_iso: "2026-12-30T03:00:01Z".into(),
        src_ip: "198.51.100.2".into(),
        host: "api.finzip.io".into(),
        method: "POST".into(),
        uri: "/api/v1/auth/login".into(),
        request_uri: "/api/v1/auth/login".into(),
        status: 401,
        honeytoken_hit: true,
        honeytoken_type: "decoy_cred_reused".into(),
        canary_token_reused: true,
        decoy_cred_reused: true,
        cross_ip_origin: "198.51.100.1".into(),
        cross_ip_swarm_hit: true,
        blueprint_id: "bp_ai_v2".into(),
        llm_adapted: true,
        ..Default::default()
    };
    let alerts = det.process_event(swarm_ev);
    assert!(!alerts.is_empty());
    let al = &alerts[0];
    assert!(format_alert(al, SiemFormat::Wazuh).contains("ai_detector"));
    assert!(format_alert(al, SiemFormat::Ocsf).contains("\"class_uid\":2001"));
    assert!(format_alert(al, SiemFormat::Ecs).contains("\"version\":\"8.11.0\""));
    assert!(format_alert(al, SiemFormat::Cef).starts_with("CEF:0|wazuh-ai-detector|ai-sentinel|"));
    assert!(format_alert(al, SiemFormat::Syslog).starts_with("<130>1 "));
}

#[test]
fn test_tls_client_hello_ja4_parser() {
    // Minimal valid TLS 1.3 ClientHello with SNI "api.finzip.io", ALPN "h2", supported_versions 0x0304
    let sni_name = b"api.finzip.io";
    let mut sni_ext = vec![0x00, 0x00]; // ext type SNI
    let sni_body_len = 5 + sni_name.len();
    sni_ext.extend_from_slice(&(sni_body_len as u16).to_be_bytes());
    sni_ext.extend_from_slice(&((sni_name.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(sni_name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_name);

    let alpn_ext = vec![0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
    let ver_ext = vec![0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    let mut exts = Vec::new();
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&alpn_ext);
    exts.extend_from_slice(&ver_ext);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    ch_body.extend_from_slice(&[0u8; 32]); // random
    ch_body.push(0); // session_id len
    ch_body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // 2 ciphers
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut hs = vec![0x01, 0x00];
    hs.extend_from_slice(&(ch_body.len() as u16).to_be_bytes());
    hs.extend_from_slice(&ch_body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    let info = parse_tls_client_hello_ja4(&rec).expect("valid JA4 parse");
    assert_eq!(info.tls_version, "tls1.3");
    assert_eq!(info.sni, "api.finzip.io");
    assert_eq!(info.alpn, "h2");
    assert!(info.ja4.starts_with("t13d0203h2_"));
}
