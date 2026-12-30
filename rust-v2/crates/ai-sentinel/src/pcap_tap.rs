//! Level 2 Zero-Touch Out-of-Band Passive Network TAP / PCAP Inspector (Pure Rust, zero libpcap!)
//!
//! Reads standard `.pcap` captures (from `tcpdump`, AWS VPC Traffic Mirroring, GCP Packet Mirroring,
//! or on-prem SPAN ports), extracts:
//! 1. Authentic FoxIO JA4 TLS ClientHello fingerprints + SNI + ALPN (`t13d1516h2_..._...`)
//! 2. Plaintext wire-order HTTP/1.x requests (`JA4H`, method, host, URI, User-Agent, POST body preview)
//! 3. Plaintext HTTP/1.x responses -> CRIFT causal artifacts for zero-touch closed-loop AI detection!

use ai_sentinel_core::detector::{extract_crift_artifacts, HttpTelemetryEvent};
use ai_sentinel_core::ja4h::{compute_ja4h, detect_tls_ua_mismatch, parse_tls_client_hello_ja4, TlsClientHelloInfo};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Default)]
pub struct PcapTapStats {
    pub packets_read: u64,
    pub tls_client_hellos: u64,
    pub http_requests: u64,
    pub http_responses: u64,
}

fn read_u16(b: &[u8], le: bool) -> u16 {
    if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }
}
fn read_u32(b: &[u8], le: bool) -> u32 {
    if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }
}

/// Parse a standard libpcap file and invoke `on_event` for each extracted HTTP/TLS telemetry event.
pub fn process_pcap_file<F>(path: &Path, mut on_event: F) -> std::io::Result<PcapTapStats>
where
    F: FnMut(HttpTelemetryEvent),
{
    let file = File::open(path)?;
    let mut rdr = BufReader::new(file);
    let mut gh = [0u8; 24];
    rdr.read_exact(&mut gh)?;

    let (le, nano) = match &gh[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Unsupported PCAP magic (expected standard libpcap format)",
            ))
        }
    };
    let linktype = read_u32(&gh[20..24], le);

    let mut stats = PcapTapStats::default();
    let mut latest_tls_by_ip: HashMap<String, TlsClientHelloInfo> = HashMap::new();
    let mut last_resp_artifacts: HashMap<String, (Vec<String>, usize, u16)> = HashMap::new();
    let mut ph = [0u8; 16];

    while rdr.read_exact(&mut ph).is_ok() {
        let ts_sec = read_u32(&ph[0..4], le) as f64;
        let ts_sub = read_u32(&ph[4..8], le) as f64;
        let ts_epoch = ts_sec + if nano { ts_sub / 1e9 } else { ts_sub / 1e6 };
        let incl_len = read_u32(&ph[8..12], le) as usize;
        if incl_len > 65_536 {
            break;
        }
        let mut pkt = vec![0u8; incl_len];
        if rdr.read_exact(&mut pkt).is_err() {
            break;
        }
        stats.packets_read += 1;

        // Locate IPv4 header based on link-layer type (Ethernet=1, Raw IP=101, Linux SLL=113, SLL2=276)
        let ip_off = match linktype {
            1 => {
                if pkt.len() < 14 { continue; }
                let etype = u16::from_be_bytes([pkt[12], pkt[13]]);
                if etype == 0x0800 { 14 } else if etype == 0x8100 && pkt.len() >= 18 { 18 } else { continue; }
            }
            101 => 0,
            113 => {
                if pkt.len() < 16 { continue; }
                if u16::from_be_bytes([pkt[14], pkt[15]]) == 0x0800 { 16 } else { continue; }
            }
            276 => {
                if pkt.len() < 20 { continue; }
                if u16::from_be_bytes([pkt[0], pkt[1]]) == 0x0800 { 20 } else { continue; }
            }
            _ => continue,
        };

        if pkt.len() < ip_off + 20 {
            continue;
        }
        let ip = &pkt[ip_off..];
        if (ip[0] >> 4) != 4 || ip[9] != 6 {
            continue; // IPv4 TCP only
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if ip.len() < ihl + 20 {
            continue;
        }
        let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).to_string();
        let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]).to_string();

        let tcp = &ip[ihl..];
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        if tcp.len() <= data_off {
            continue;
        }
        let payload = &tcp[data_off..];
        if payload.is_empty() {
            continue;
        }

        // 1. Check TLS ClientHello -> extract JA4 + SNI + ALPN
        if let Some(tls_info) = parse_tls_client_hello_ja4(payload) {
            stats.tls_client_hellos += 1;
            latest_tls_by_ip.insert(src_ip, tls_info);
            continue;
        }

        // 2. Check plaintext HTTP/1.x Response (for out-of-band CRIFT tracking)
        if payload.starts_with(b"HTTP/1.") {
            stats.http_responses += 1;
            if let Some((status, ct, hdrs, body)) = parse_http_response(payload) {
                let arts = extract_crift_artifacts(&hdrs, body, &ct);
                last_resp_artifacts.insert(dst_ip, (arts, body.len(), status));
            }
            continue;
        }

        // 3. Check plaintext HTTP/1.x Request -> wire-exact JA4H + telemetry event
        if let Some((method, req_uri, proto, hdrs, body)) = parse_http_request(payload) {
            stats.http_requests += 1;
            let (_, ja4h_ab) = compute_ja4h(&method, &proto, &hdrs);
            let mut host = String::new();
            let mut ua = String::new();
            let mut referer = String::new();
            let mut accept = String::new();
            let mut accept_lang = String::new();
            for (k, v) in &hdrs {
                match k.to_ascii_lowercase().as_str() {
                    "host" => host = v.split(':').next().unwrap_or(v).to_string(),
                    "user-agent" => ua = v.clone(),
                    "referer" => referer = v.clone(),
                    "accept" => accept = v.clone(),
                    "accept-language" => accept_lang = v.clone(),
                    _ => {}
                }
            }
            let tls_meta = latest_tls_by_ip.get(&src_ip);
            let (ja4, tls_mm) = if let Some(tm) = tls_meta {
                (tm.ja4.clone(), detect_tls_ua_mismatch(&ua, &tm.tls_version, &tm.alpn, &proto))
            } else {
                (String::new(), false)
            };
            let (emitted_arts, resp_bytes, resp_status) = last_resp_artifacts
                .remove(&src_ip)
                .unwrap_or((Vec::new(), 0, 200));

            let uri = req_uri.split('?').next().unwrap_or("/").to_string();
            let body_preview: String = if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                String::from_utf8_lossy(&body[..body.len().min(512)]).to_string()
            } else {
                String::new()
            };
            let ts_iso = chrono::DateTime::from_timestamp(ts_epoch as i64, 0)
                .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_else(|| format!("{:.3}", ts_epoch));

            on_event(HttpTelemetryEvent {
                ts_epoch,
                ts_iso,
                src_ip,
                host,
                method,
                uri,
                request_uri: req_uri,
                status: resp_status,
                response_bytes: resp_bytes,
                user_agent: ua,
                referer,
                accept,
                accept_language: accept_lang,
                ja4,
                ja4h_ab,
                tls_ua_mismatch: tls_mm,
                emitted_artifacts: emitted_arts,
                req_body_preview: body_preview,
                ..Default::default()
            });
        }
    }

    Ok(stats)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_request(payload: &[u8]) -> Option<(String, String, String, Vec<(String, String)>, &[u8])> {
    let methods = ["GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "];
    if !methods.iter().any(|m| payload.starts_with(m.as_bytes())) {
        return None;
    }
    let hend = find_header_end(payload).unwrap_or(payload.len());
    let head_str = std::str::from_utf8(&payload[..hend]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let req_uri = parts.next()?.to_string();
    let proto = parts.next().unwrap_or("HTTP/1.1").to_string();
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body = if hend + 4 <= payload.len() { &payload[hend + 4..] } else { &[] };
    Some((method, req_uri, proto, hdrs, body))
}

fn parse_http_response(payload: &[u8]) -> Option<(u16, String, Vec<(String, String)>, &[u8])> {
    let hend = find_header_end(payload).unwrap_or(payload.len());
    let head_str = std::str::from_utf8(&payload[..hend]).ok()?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut hdrs = Vec::new();
    let mut ct = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let ks = k.trim().to_string();
            let vs = v.trim().to_string();
            if ks.eq_ignore_ascii_case("content-type") {
                ct = vs.clone();
            }
            hdrs.push((ks, vs));
        }
    }
    let body = if hend + 4 <= payload.len() { &payload[hend + 4..] } else { &[] };
    Some((status, ct, hdrs, body))
}
