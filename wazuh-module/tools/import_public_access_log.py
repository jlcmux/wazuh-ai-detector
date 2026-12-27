#!/usr/bin/env python3
"""
Public Web Access Log Importer (Apache / Nginx Combined -> Telemetry JSONL)
===========================================================================
Converts public academic web server access logs (such as the AIT Log Data Set
v2 on Zenodo or OJS Web Access Logs) into the structured JSONL format expected
by `ai_agent_detector.py` and `analysis/evaluate_metrics.py`.

This enables external validation of false-positive rates (FPR) on real-world
multi-day enterprise web traffic and public academic benchmarks.
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional


COMBINED_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+(?P<proto>HTTP/[\d.]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def parse_clf_timestamp(ts_str: str) -> Optional[datetime]:
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S.%f %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(ts_str.strip(), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def convert_line(line: str, source_tag: str) -> Optional[Dict[str, object]]:
    m = COMBINED_LOG_RE.match(line.strip())
    if not m:
        return None
    dt = parse_clf_timestamp(m.group("ts"))
    if dt is None:
        return None

    target = m.group("target")
    parsed = urllib.parse.urlsplit(target)
    bytes_raw = m.group("bytes")
    bytes_sent = int(bytes_raw) if bytes_raw.isdigit() else 0

    return {
        "telemetry": {
            "source": source_tag,
            "gateway_version": "imported_clf",
            "ts_iso": dt.isoformat(),
            "ts_epoch": round(dt.timestamp(), 6),
            "remote_addr": m.group("ip"),
            "x_forwarded_for": "",
            "xff_spoof_attempt": False,
            "ja4h": "",
            "ja4h_ab": "",
            "method": m.group("method"),
            "uri": parsed.path or "/",
            "args": parsed.query or "",
            "request_uri": target,
            "protocol": m.group("proto"),
            "status": int(m.group("status")),
            "bytes_sent": bytes_sent,
            "response_bytes": bytes_sent,
            "request_length": len(line),
            "request_time": 0.0,
            "upstream_response_time": "-",
            "user_agent": m.group("ua") or "",
            "referer": "" if (m.group("referer") in (None, "-")) else m.group("referer"),
            "content_type": "",
            "accept": "",
            "accept_language": "",
            "auth_present": False,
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


def main() -> None:
    parser = argparse.ArgumentParser(description="Import public Apache/Nginx combined logs into data/labeled/")
    parser.add_argument("--input", required=True, type=Path, help="Path to public combined access.log")
    parser.add_argument("--group", required=True, choices=["A", "B", "D"], help="Dataset group (A=benign, B=scanner, D=manual)")
    parser.add_argument("--tool", required=True, help="Source label (e.g., ait_lds_v2_benign, ait_lds_v2_manual)")
    parser.add_argument("--name", required=True, help="Unique experiment output name")
    parser.add_argument("--filter-ip", default="", help="Optional: keep only events matching this IP")
    parser.add_argument("--max-events", type=int, default=50000, help="Maximum lines to import")
    parser.add_argument("--notes", default="", help="Citation / dataset notes")
    args = parser.parse_args()

    out_dir = Path(__file__).resolve().parent.parent / "data" / "labeled"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_jsonl = out_dir / f"{args.group}_{args.name}.jsonl"
    out_access = out_dir / f"{args.group}_{args.name}.access.log"
    out_meta = out_dir / f"{args.group}_{args.name}.meta.json"

    imported = 0
    skipped = 0
    first_ts = None
    last_ts = None

    with (
        args.input.open("r", encoding="utf-8", errors="replace") as fin,
        out_jsonl.open("w", encoding="utf-8") as fj,
        out_access.open("w", encoding="utf-8") as fa,
    ):
        for raw_line in fin:
            if imported >= args.max_events:
                break
            rec = convert_line(raw_line, source_tag="public_dataset_import")
            if rec is None:
                skipped += 1
                continue
            telem = rec["telemetry"]
            if args.filter_ip and telem["remote_addr"] != args.filter_ip:
                continue
            ts = float(telem["ts_epoch"])
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            fj.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fa.write(raw_line.rstrip("\n") + "\n")
            imported += 1

    meta = {
        "experiment_name": args.name,
        "group": args.group,
        "tool": args.tool,
        "llm_model": "none",
        "honeytokens_enabled": False,
        "notes": args.notes or f"Imported from public access log {args.input.name}",
        "captured_events": imported,
        "captured_combined_events": imported,
        "skipped_lines": skipped,
        "duration_s": round((last_ts - first_ts), 2) if (first_ts is not None and last_ts is not None) else 0.0,
        "dataset_file": out_jsonl.name,
        "combined_log_file": out_access.name,
    }
    out_meta.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[import] Wrote {imported} events ({skipped} skipped) -> {out_jsonl}")


if __name__ == "__main__":
    main()
