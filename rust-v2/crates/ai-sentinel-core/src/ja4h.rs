use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn sha256_12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn extract_ja4h_lang(accept_language: &str) -> String {
    if accept_language.is_empty() {
        return "0000".to_string();
    }
    let primary = accept_language
        .split(',')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let cleaned: String = primary
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if cleaned.is_empty() {
        return "0000".to_string();
    }
    let mut padded = cleaned;
    padded.push_str("0000");
    padded.truncate(4);
    padded
}

/// Compute FoxIO-compatible JA4H fingerprint over wire-order HTTP headers.
/// Returns `(ja4h_full, ja4h_ab)` where `ja4h_ab = "{ja4h_a}_{ja4h_b}"`.
pub fn compute_ja4h(
    method: &str,
    request_version: &str,
    raw_headers: &[(String, String)],
) -> (String, String) {
    let mut m2: String = method.to_ascii_lowercase().chars().take(2).collect();
    while m2.len() < 2 {
        m2.push('x');
    }
    let digits: String = request_version
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    let v2 = if digits.len() >= 2 {
        digits[..2].to_string()
    } else {
        "11".to_string()
    };

    let mut has_cookie = false;
    let mut has_referer = false;
    let mut accept_lang = String::new();
    let mut ordered_headers: Vec<String> = Vec::with_capacity(raw_headers.len());
    let mut cookie_names: Vec<String> = Vec::new();
    let mut cookie_pairs: Vec<String> = Vec::new();

    for (name, val) in raw_headers {
        let lname = name.trim().to_ascii_lowercase();
        if lname.starts_with("x-edge-") {
            continue;
        }
        if lname == "cookie" {
            has_cookie = true;
            for part in val.split(';') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                if let Some((ck, cv)) = p.split_once('=') {
                    cookie_names.push(ck.trim().to_string());
                    cookie_pairs.push(format!("{}={}", ck.trim(), cv.trim()));
                } else {
                    cookie_names.push(p.to_string());
                    cookie_pairs.push(p.to_string());
                }
            }
            continue;
        }
        if lname == "referer" {
            has_referer = true;
            continue;
        }
        if lname == "accept-language" && accept_lang.is_empty() {
            accept_lang = val.clone();
        }
        ordered_headers.push(lname);
    }

    let c_flag = if has_cookie { 'c' } else { 'n' };
    let r_flag = if has_referer { 'r' } else { 'n' };
    let hdr_count = ordered_headers.len().min(99);
    let lang4 = extract_ja4h_lang(&accept_lang);

    let ja4h_a = format!("{}{}{}{}{:02}{}", m2, v2, c_flag, r_flag, hdr_count, lang4);
    let ja4h_b = sha256_12(&ordered_headers.join(","));

    cookie_names.sort();
    cookie_pairs.sort();
    let ja4h_c = if cookie_names.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_12(&cookie_names.join(","))
    };
    let ja4h_d = if cookie_pairs.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_12(&cookie_pairs.join(","))
    };

    (
        format!("{}_{}_{}_{}", ja4h_a, ja4h_b, ja4h_c, ja4h_d),
        format!("{}_{}", ja4h_a, ja4h_b),
    )
}

fn modern_browser_ua_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(chrome/1\d{2}|firefox/1\d{2}|edg/1\d{2}|version/1[6-9].*safari/605)")
            .unwrap()
    })
}

/// Detect scripting/automation stacks spoofing modern browsers over HTTPS:
/// modern Chrome/Firefox/Edge/Safari negotiate HTTP/2 (h2) or HTTP/3 (h3) and TLS 1.3,
/// whereas Python requests/urllib3/curl/basic scripts typically use HTTP/1.1 without h2 ALPN.
pub fn detect_tls_ua_mismatch(
    ua: &str,
    tls_version: &str,
    tls_alpn: &str,
    client_proto: &str,
) -> bool {
    if tls_version.is_empty() || ua.is_empty() {
        return false;
    }
    if !modern_browser_ua_re().is_match(ua) {
        return false;
    }
    let tv = tls_version.trim().to_ascii_lowercase();
    let alpn = tls_alpn.trim().to_ascii_lowercase();
    let proto = client_proto.trim().to_ascii_uppercase();
    if matches!(tv.as_str(), "tls1.0" | "tls1.1" | "769" | "770") {
        return true;
    }
    if proto.starts_with("HTTP/1") && alpn != "h2" && alpn != "h3" {
        return true;
    }
    false
}

fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0x00ff))
}

/// Parsed TLS ClientHello metadata + authentic FoxIO JA4 fingerprint (`t13d1516h2_..._...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub ja4: String,
    pub tls_version: String,
    pub sni: String,
    pub alpn: String,
}

/// Parse a raw TLS ClientHello record (starting at TLS record header 0x16 0x03 ..)
/// and compute an authentic FoxIO JA4 fingerprint. Used by `ai-sentinel tap` on passive PCAP/Mirror streams.
pub fn parse_tls_client_hello_ja4(data: &[u8]) -> Option<TlsClientHelloInfo> {
    if data.len() < 45 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + rec_len.min(data.len() - 5) {
        return None;
    }
    let hs = &data[5..];
    if hs.len() < 40 || hs[0] != 0x01 {
        return None; // Not ClientHello
    }
    let mut pos = 4; // handshake type + 3-byte length
    let legacy_ver = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    pos += 2 + 32; // version + random
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > hs.len() {
        return None;
    }
    let mut ciphers: Vec<u16> = Vec::new();
    for chunk in hs[pos..pos + cs_len].chunks_exact(2) {
        let c = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(c) {
            ciphers.push(c);
        }
    }
    pos += cs_len;
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;

    let mut exts: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut sni = String::new();
    let mut alpn = String::new();
    let mut best_ver = legacy_ver;

    if pos + 2 <= hs.len() {
        let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        let end = (pos + ext_total).min(hs.len());
        while pos + 4 <= end {
            let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > end {
                break;
            }
            let edata = &hs[pos..pos + elen];
            if !is_grease(etype) {
                exts.push(etype);
            }
            match etype {
                0x0000 => {
                    // SNI
                    if edata.len() >= 5 {
                        let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + name_len <= edata.len() {
                            sni = String::from_utf8_lossy(&edata[5..5 + name_len]).to_string();
                        }
                    }
                }
                0x0010 => {
                    // ALPN
                    if edata.len() >= 3 {
                        let plen = edata[2] as usize;
                        if 3 + plen <= edata.len() {
                            alpn = String::from_utf8_lossy(&edata[3..3 + plen]).to_string();
                        }
                    }
                }
                0x002b => {
                    // supported_versions
                    if !edata.is_empty() {
                        let vlen = edata[0] as usize;
                        if 1 + vlen <= edata.len() {
                            for ch in edata[1..1 + vlen].chunks_exact(2) {
                                let v = u16::from_be_bytes([ch[0], ch[1]]);
                                if !is_grease(v) && v > best_ver {
                                    best_ver = v;
                                }
                            }
                        }
                    }
                }
                0x000d => {
                    // signature_algorithms
                    if edata.len() >= 2 {
                        let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        if 2 + slen <= edata.len() {
                            for ch in edata[2..2 + slen].chunks_exact(2) {
                                sig_algs.push(u16::from_be_bytes([ch[0], ch[1]]));
                            }
                        }
                    }
                }
                _ => {}
            }
            pos += elen;
        }
    }

    let (ver_code, ver_str) = match best_ver {
        0x0304 => ("13", "tls1.3"),
        0x0303 => ("12", "tls1.2"),
        0x0302 => ("11", "tls1.1"),
        0x0301 => ("10", "tls1.0"),
        _ => ("00", "tls"),
    };
    let sni_flag = if sni.is_empty() { 'i' } else { 'd' };
    let alpn2 = if alpn.is_empty() {
        "00".to_string()
    } else {
        let bytes = alpn.as_bytes();
        let first = bytes[0] as char;
        let last = bytes[bytes.len() - 1] as char;
        format!("{}{}", first, last)
    };
    let ja4_a = format!(
        "t{}{}{:02}{:02}{}",
        ver_code,
        sni_flag,
        ciphers.len().min(99),
        exts.len().min(99),
        alpn2
    );

    ciphers.sort_unstable();
    let c_str: Vec<String> = ciphers.iter().map(|c| format!("{:04x}", c)).collect();
    let ja4_b = sha256_12(&c_str.join(","));

    let mut exts_filtered: Vec<u16> = exts
        .into_iter()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    exts_filtered.sort_unstable();
    let e_str: Vec<String> = exts_filtered.iter().map(|e| format!("{:04x}", e)).collect();
    let s_str: Vec<String> = sig_algs.iter().map(|s| format!("{:04x}", s)).collect();
    let ja4_c_raw = if s_str.is_empty() {
        e_str.join(",")
    } else {
        format!("{}_{}", e_str.join(","), s_str.join(","))
    };
    let ja4_c = sha256_12(&ja4_c_raw);

    Some(TlsClientHelloInfo {
        ja4: format!("{}_{}_{}", ja4_a, ja4_b, ja4_c),
        tls_version: ver_str.to_string(),
        sni,
        alpn,
    })
}
