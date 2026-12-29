#!/usr/bin/env python3
"""
Universal Reverse-Proxy JSON Access Log Importer (NGINX / Envoy / Traefik / HAProxy / Caddy)
============================================================================================
Auto-detects structured JSON access logs emitted by common enterprise reverse
proxies and normalizes them into the `telemetry.jsonl` schema consumed by
`ai_agent_detector.py` (which in turn emits OCSF, ECS, CEF, Syslog, Wazuh, or
Webhook alerts).

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import json
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

try:
    from import_caddy_log import convert_caddy_record
except ImportError:  # pragma: no cover
    from .import_caddy_log import convert_caddy_record


def _parse_iso_epoch(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip()
    try:
        return float(s)
    except ValueError:
        pass
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _strip_port(ip_raw: str) -> str:
    s = (ip_raw or "").strip()
    if s.count(":") == 1 and "." in s:
        return s.split(":", 1)[0]
    return s


def convert_proxy_json_record(rec: Dict[str, Any], source_tag: str = "proxy_json") -> Optional[Dict[str, Any]]:
    """Auto-detect and normalize native telemetry, Caddy v2, Traefik, Envoy, or NGINX JSON."""
    if not isinstance(rec, dict):
        return None

    # 1. Already in native `{"telemetry": {...}}` schema
    if isinstance(rec.get("telemetry"), dict) and "ts_epoch" in rec["telemetry"]:
        return rec

    # 2. Caddy v2 JSON (`{"ts": ..., "request": {"remote_ip": ..., "headers": ...}}`)
    if isinstance(rec.get("request"), dict) and "ts" in rec:
        return convert_caddy_record(rec, source_tag=source_tag)

    # 3. Traefik JSON (`ClientHost`, `RequestMethod`, `RequestPath`, `DownstreamStatus`)
    if "ClientHost" in rec and "RequestMethod" in rec:
        ts_epoch = _parse_iso_epoch(rec.get("StartUTC") or rec.get("time"))
        if ts_epoch is None:
            return None
        raw_uri = str(rec.get("RequestPath") or "/")
        parsed = urllib.parse.urlsplit(raw_uri)
        ua = str(rec.get("request_User-Agent") or "")
        accept = str(rec.get("request_Accept") or "")
        accept_lang = str(rec.get("request_Accept-Language") or "")
        referer = str(rec.get("request_Referer") or "")
        xff = str(rec.get("request_X-Forwarded-For") or "")
        size = int(rec.get("DownstreamContentSize") or 0)
        return {
            "telemetry": {
                "source": "traefik_json",
                "gateway_version": "traefik_imported",
                "host": str(rec.get("RequestHost") or ""),
                "ts_iso": datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat(),
                "ts_epoch": round(ts_epoch, 6),
                "remote_addr": _strip_port(str(rec.get("ClientHost") or "")),
                "x_forwarded_for": xff,
                "xff_spoof_attempt": bool(xff),
                "ja4h": "",
                "ja4h_ab": str(rec.get("ja4h_ab") or ""),
                "method": str(rec.get("RequestMethod") or "GET").upper(),
                "uri": parsed.path or "/",
                "args": parsed.query or "",
                "request_uri": raw_uri,
                "protocol": str(rec.get("RequestProtocol") or "HTTP/1.1"),
                "status": int(rec.get("DownstreamStatus") or 0),
                "bytes_sent": size,
                "response_bytes": size,
                "request_length": int(rec.get("RequestContentSize") or 0),
                "request_time": round(float(rec.get("Duration") or 0.0) / 1e9, 6),
                "user_agent": ua,
                "referer": referer,
                "content_type": str(rec.get("request_Content-Type") or ""),
                "accept": accept,
                "accept_language": accept_lang,
                "honeytoken_hit": False,
                "honeytoken_type": "none",
                "tarpit_active": False,
                "tarpit_stage": "none",
            }
        }

    # 4. Envoy JSON (`start_time`, `downstream_remote_address`, `response_code`, `path`)
    if "downstream_remote_address" in rec and "response_code" in rec:
        ts_epoch = _parse_iso_epoch(rec.get("start_time"))
        if ts_epoch is None:
            return None
        raw_uri = str(rec.get("path") or rec.get("x_envoy_original_path") or "/")
        parsed = urllib.parse.urlsplit(raw_uri)
        size = int(rec.get("bytes_sent") or 0)
        return {
            "telemetry": {
                "source": "envoy_json",
                "gateway_version": "envoy_imported",
                "host": str(rec.get("authority") or ""),
                "ts_iso": datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat(),
                "ts_epoch": round(ts_epoch, 6),
                "remote_addr": _strip_port(str(rec.get("downstream_remote_address") or "")),
                "x_forwarded_for": str(rec.get("x_forwarded_for") or ""),
                "xff_spoof_attempt": bool(rec.get("x_forwarded_for")),
                "ja4h": "",
                "ja4h_ab": str(rec.get("ja4h_ab") or ""),
                "method": str(rec.get("method") or "GET").upper(),
                "uri": parsed.path or "/",
                "args": parsed.query or "",
                "request_uri": raw_uri,
                "protocol": str(rec.get("protocol") or "HTTP/1.1"),
                "status": int(rec.get("response_code") or 0),
                "bytes_sent": size,
                "response_bytes": size,
                "request_length": int(rec.get("bytes_received") or 0),
                "request_time": round(float(rec.get("duration") or 0.0) / 1000.0, 6),
                "user_agent": str(rec.get("user_agent") or ""),
                "referer": str(rec.get("referer") or ""),
                "content_type": str(rec.get("content_type") or ""),
                "accept": str(rec.get("accept") or ""),
                "accept_language": str(rec.get("accept_language") or ""),
                "honeytoken_hit": False,
                "honeytoken_type": "none",
                "tarpit_active": False,
                "tarpit_stage": "none",
            }
        }

    # 5. Generic NGINX / HAProxy flat JSON (`remote_addr` + `status` + `uri`/`request_uri`)
    if "remote_addr" in rec and "status" in rec:
        ts_epoch = _parse_iso_epoch(rec.get("ts_epoch") or rec.get("msec") or rec.get("time_iso8601") or rec.get("timestamp"))
        if ts_epoch is None:
            return None
        raw_uri = str(rec.get("request_uri") or rec.get("uri") or "/")
        parsed = urllib.parse.urlsplit(raw_uri)
        size = int(rec.get("bytes_sent") or rec.get("body_bytes_sent") or 0)
        return {
            "telemetry": {
                "source": source_tag,
                "gateway_version": "nginx_json_imported",
                "host": str(rec.get("host") or ""),
                "ts_iso": datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat(),
                "ts_epoch": round(ts_epoch, 6),
                "remote_addr": _strip_port(str(rec.get("remote_addr") or "")),
                "x_forwarded_for": str(rec.get("http_x_forwarded_for") or rec.get("x_forwarded_for") or ""),
                "xff_spoof_attempt": bool(rec.get("http_x_forwarded_for") or rec.get("x_forwarded_for")),
                "ja4h": str(rec.get("ja4h") or ""),
                "ja4h_ab": str(rec.get("ja4h_ab") or ""),
                "method": str(rec.get("request_method") or rec.get("method") or "GET").upper(),
                "uri": parsed.path or "/",
                "args": parsed.query or "",
                "request_uri": raw_uri,
                "protocol": str(rec.get("server_protocol") or rec.get("protocol") or "HTTP/1.1"),
                "status": int(rec.get("status") or 0),
                "bytes_sent": size,
                "response_bytes": size,
                "request_length": int(rec.get("request_length") or 0),
                "request_time": float(rec.get("request_time") or 0.0),
                "user_agent": str(rec.get("http_user_agent") or rec.get("user_agent") or ""),
                "referer": str(rec.get("http_referer") or rec.get("referer") or ""),
                "content_type": str(rec.get("http_content_type") or rec.get("content_type") or ""),
                "accept": str(rec.get("http_accept") or rec.get("accept") or ""),
                "accept_language": str(rec.get("http_accept_language") or rec.get("accept_language") or ""),
                "honeytoken_hit": False,
                "honeytoken_type": "none",
                "tarpit_active": False,
                "tarpit_stage": "none",
            }
        }

    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert NGINX/Envoy/Traefik/Caddy JSON logs to telemetry JSONL")
    parser.add_argument("--input", required=True, type=Path, help="Input proxy JSON access log")
    parser.add_argument("--output", required=True, type=Path, help="Output telemetry.jsonl")
    parser.add_argument("--source-tag", default="proxy_json", help="Source label")
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    ok = 0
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
            conv = convert_proxy_json_record(raw, source_tag=args.source_tag)
            if conv is None:
                skipped += 1
                continue
            fout.write(json.dumps(conv, ensure_ascii=False) + "\n")
            ok += 1

    print(f"[import_proxy_json] Converted {ok} events ({skipped} skipped) -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
