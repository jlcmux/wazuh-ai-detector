#!/usr/bin/env python3
"""
Caddy v2 Structured JSON Access Log Importer (Caddy -> Telemetry JSONL)
=======================================================================
Converts Caddy v2 `format json` HTTP/HTTPS access logs into the structured
telemetry JSONL format consumed by `ai_agent_detector.py`.

Proxy-Aware Design Note:
  Caddy (Go + Zap) serializes `request.headers` by iterating Go's unordered
  `map[string][]string`, so JSON key order is randomized per request. This
  importer therefore NEVER hashes JSON key order as wire-order JA4H; instead,
  it defaults to graceful degradation (`ja4h_ab=""`) or optionally computes a
  deterministic sorted header-set + TLS stack fingerprint (`--header-set-fp`),
  excluding volatile headers (`cookie`, `referer`, `host`, `content-length`,
  `content-type`, `if-*`) to avoid false stack-switch alerts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

MODERN_BROWSER_UA_RE = re.compile(
    r"(chrome/1\d{2}|firefox/1\d{2}|edg/1\d{2}|version/1[6-9].*safari/605)",
    re.IGNORECASE,
)


VOLATILE_HEADERS = {
    "cookie",
    "referer",
    "host",
    "content-length",
    "content-type",
    "if-modified-since",
    "if-none-match",
    "range",
    "x-forwarded-for",
    "x-real-ip",
}


def _first_hdr(headers: Dict[str, Any], name_lower: str) -> str:
    for k, v in headers.items():
        if k.lower() == name_lower:
            if isinstance(v, list) and v:
                return str(v[0])
            if isinstance(v, str):
                return v
    return ""


def _compute_caddy_deterministic_fp(
    method: str,
    proto: str,
    headers: Dict[str, Any],
    tls: Dict[str, Any],
) -> str:
    """
    Order-independent client stack fingerprint safe for Caddy Go-map JSON logs:
    combines HTTP method/version prefix + sorted non-volatile header names +
    TLS version/cipher/ALPN.
    """
    m2 = (method or "GET").lower()[:2].ljust(2, "x")
    ver = "20" if "2" in (proto or "") else ("30" if "3" in (proto or "") else "11")
    has_cookie = "c" if any(k.lower() == "cookie" for k in headers) else "n"
    has_ref = "r" if any(k.lower() == "referer" for k in headers) else "n"
    stable_names = sorted(k.lower() for k in headers if k.lower() not in VOLATILE_HEADERS)
    hdr_count = min(99, len(stable_names))
    lang_raw = _first_hdr(headers, "accept-language")
    lang_code = "".join(ch for ch in lang_raw.lower() if ch.isalnum())[:4].ljust(4, "0") or "0000"
    ja4h_a = f"{m2}{ver}{has_cookie}{has_ref}{hdr_count:02d}{lang_code}"

    tls_sig = f"{tls.get('version', '')}:{tls.get('cipher_suite', '')}:{tls.get('proto', '')}" if isinstance(tls, dict) else ""
    fp_material = ",".join(stable_names) + "|" + tls_sig
    ja4h_b = hashlib.sha256(fp_material.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"{ja4h_a}_{ja4h_b}"


def convert_caddy_record(
    rec: Dict[str, Any],
    source_tag: str = "caddy_access_json",
    enable_header_set_fp: bool = False,
) -> Optional[Dict[str, Any]]:
    req = rec.get("request")
    if not isinstance(req, dict):
        return None

    ts_raw = rec.get("ts")
    if ts_raw is None:
        return None
    try:
        ts_epoch = float(ts_raw)
    except (TypeError, ValueError):
        return None

    remote_ip = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
    if not remote_ip:
        return None
    # Strip :port if present on IPv4
    if remote_ip.count(":") == 1 and "." in remote_ip:
        remote_ip = remote_ip.split(":", 1)[0]

    method = str(req.get("method") or "GET").upper()
    raw_uri = str(req.get("uri") or "/")
    parsed = urllib.parse.urlsplit(raw_uri)
    uri = parsed.path or "/"
    args = parsed.query or ""
    proto = str(req.get("proto") or "HTTP/1.1")
    headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    tls = req.get("tls") if isinstance(req.get("tls"), dict) else {}
    resp_headers = rec.get("resp_headers") if isinstance(rec.get("resp_headers"), dict) else {}

    ua = _first_hdr(headers, "user-agent")
    referer = _first_hdr(headers, "referer")
    accept = _first_hdr(headers, "accept")
    accept_lang = _first_hdr(headers, "accept-language")
    content_type = _first_hdr(headers, "content-type")
    xff = _first_hdr(headers, "x-forwarded-for")
    auth_present = bool(_first_hdr(headers, "authorization") or _first_hdr(headers, "x-api-key"))
    resp_ct = _first_hdr(resp_headers, "content-type").split(";")[0].strip().lower()

    ja4h_ab = _compute_caddy_deterministic_fp(method, proto, headers, tls) if enable_header_set_fp else ""
    status = int(rec.get("status") or 0)
    size = int(rec.get("size") or 0)
    duration = round(float(rec.get("duration") or 0.0), 6)
    dt_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat()

    tls_ver_raw = str(tls.get("version") or "")
    tls_ver = {"772": "tls1.3", "771": "tls1.2", "770": "tls1.1", "769": "tls1.0"}.get(tls_ver_raw, tls_ver_raw)
    tls_cipher = str(tls.get("cipher_suite") or "")
    tls_alpn = str(tls.get("proto") or "")
    tls_ua_mismatch = bool(
        tls_ver
        and ua
        and MODERN_BROWSER_UA_RE.search(ua)
        and (
            tls_ver in ("tls1.0", "tls1.1")
            or (proto.upper().startswith("HTTP/1") and tls_alpn.lower() not in ("h2", "h3"))
        )
    )

    return {
        "telemetry": {
            "source": source_tag,
            "gateway_version": "caddy_v2_imported",
            "host": str(req.get("host") or ""),
            "ts_iso": dt_iso,
            "ts_epoch": round(ts_epoch, 6),
            "remote_addr": remote_ip,
            "x_forwarded_for": xff,
            "xff_spoof_attempt": bool(xff),
            "ja4h": "",
            "ja4h_ab": ja4h_ab,
            "tls_version": tls_ver,
            "tls_cipher": tls_cipher,
            "tls_alpn": tls_alpn,
            "client_proto": proto,
            "tls_ua_mismatch": tls_ua_mismatch,
            "header_count": len(headers),
            "method": method,
            "uri": uri,
            "args": args,
            "request_uri": raw_uri,
            "protocol": proto,
            "status": status,
            "bytes_sent": size,
            "response_bytes": size,
            "response_content_type": resp_ct,
            "request_length": int(rec.get("bytes_read") or 0),
            "request_time": duration,
            "upstream_response_time": "-",
            "user_agent": ua,
            "referer": referer,
            "content_type": content_type,
            "accept": accept,
            "accept_language": accept_lang,
            "auth_present": auth_present,
            "honeytoken_hit": False,
            "honeytoken_type": "none",
            "canary_token_reused": False,
            "polymorphic_ctx": "",
            "cross_ip_origin": "",
            "cross_ip_swarm_hit": False,
            "emitted_artifacts": [],
            "req_body_tokens": [],
            "tarpit_active": False,
            "tarpit_stage": "none",
            "tarpit_delay_ms": 0,
        }
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert Caddy v2 JSON access logs to telemetry JSONL")
    parser.add_argument("--input", required=True, type=Path, help="Caddy access.json file")
    parser.add_argument("--output", required=True, type=Path, help="Output telemetry.jsonl path")
    parser.add_argument("--source-tag", default="caddy_honeypot", help="Telemetry source label")
    parser.add_argument(
        "--header-set-fp",
        action="store_true",
        help="Compute order-independent sorted header-set + TLS fingerprint into ja4h_ab",
    )
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    imported = 0
    skipped = 0
    with args.input.open("r", encoding="utf-8", errors="replace") as fin, args.output.open("w", encoding="utf-8") as fout:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            rec = convert_caddy_record(raw, source_tag=args.source_tag, enable_header_set_fp=args.header_set_fp)
            if rec is None:
                skipped += 1
                continue
            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            imported += 1

    print(f"[import_caddy_log] Converted {imported} events ({skipped} skipped) -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
