#!/usr/bin/env python3
"""
SIEM-Agnostic Alert Formatters & Transport Sinks (Zero-Dependency Stdlib)
=========================================================================
Transforms internal `ai_agent_detector` alerts into universal SIEM schemas so
any SOC stack (Splunk, Microsoft Sentinel, Elastic SIEM, QRadar, Google SecOps
/ Chronicle, Datadog, FortiSIEM, Wazuh, or SOAR webhooks) can ingest alerts
without vendor-specific decoders.

Supported output formats:
  - `wazuh`  : Native Wazuh JSONL (`{"ai_detector": ...}`) [default]
  - `ocsf`   : OCSF v1.3.0 Security Finding (`class_uid: 2001`, `category_uid: 2`)
  - `ecs`    : Elastic Common Schema v8.11 (`@timestamp`, `event.*`, `source.ip`, ...)
  - `cef`    : ArcSight / QRadar / Sentinel Common Event Format (CEF:0)
  - `syslog` : RFC 5424 Syslog wrapping CEF (file or UDP/TCP syslog sink)

Optional network sinks (fail-open, non-blocking short timeout):
  - Syslog UDP/TCP (`syslog_host`, `syslog_port`, `syslog_proto`)
  - HTTP JSON Webhook (`webhook_url`) for Shuffle, Tines, XSOAR, Slack, Teams
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple


SUPPORTED_FORMATS = ("wazuh", "ocsf", "ecs", "cef", "syslog")

SEVERITY_MAP: Dict[str, Dict[str, Any]] = {
    "low": {
        "ocsf_id": 2,
        "ocsf_label": "Low",
        "ecs_num": 25,
        "cef": 3,
        "syslog_sev": 6,  # Informational
    },
    "medium": {
        "ocsf_id": 3,
        "ocsf_label": "Medium",
        "ecs_num": 50,
        "cef": 5,
        "syslog_sev": 4,  # Warning
    },
    "high": {
        "ocsf_id": 4,
        "ocsf_label": "High",
        "ecs_num": 75,
        "cef": 8,
        "syslog_sev": 3,  # Error
    },
    "critical": {
        "ocsf_id": 5,
        "ocsf_label": "Critical",
        "ecs_num": 95,
        "cef": 10,
        "syslog_sev": 2,  # Critical
    },
}

MITRE_BY_EVENT: Dict[str, Tuple[str, str, str]] = {
    "ai_agent_confirmed_hybrid": ("TA0043", "T1595.002", "Active Scanning: Vulnerability Scanning"),
    "ai_agent_behavioral_high": ("TA0043", "T1595.002", "Active Scanning: Vulnerability Scanning"),
    "cross_ip_swarm_detected": ("TA0011", "T1090.003", "Proxy: Multi-hop Proxy"),
    "ja4h_ua_spoof_switch": ("TA0005", "T1036", "Masquerading"),
    "honeytoken_canary_reused": ("TA0006", "T1552", "Unsecured Credentials"),
    "honeytoken_l1_hit": ("TA0007", "T1083", "File and Directory Discovery"),
    "llm_error_correction_loop": ("TA0001", "T1190", "Exploit Public-Facing Application"),
    "multi_toolchain_switch": ("TA0043", "T1595", "Active Scanning"),
    "classic_scanner_detected": ("TA0043", "T1595.001", "Active Scanning: Scanning IP Blocks"),
}


def _cef_escape_header(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_escape_ext(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def _extract_core(alert: Dict[str, Any]) -> Dict[str, Any]:
    ad = alert.get("ai_detector") or alert
    feats = ad.get("features") or {}
    scores = feats.get("scores") or {}
    bimod = feats.get("bimodality") or {}
    etype = str(ad.get("event_type") or "unknown")
    sev = str(ad.get("severity") or "medium").lower()
    sev_meta = SEVERITY_MAP.get(sev, SEVERITY_MAP["medium"])
    tactic_id, tech_id, tech_name = MITRE_BY_EVENT.get(
        etype, ("TA0043", "T1595", "Active Scanning")
    )
    ts_iso = str(ad.get("ts_iso") or datetime.now(timezone.utc).isoformat())
    ts_epoch = float(ad.get("ts_epoch") or datetime.now(timezone.utc).timestamp())
    return {
        "ad": ad,
        "feats": feats,
        "scores": scores,
        "bimod": bimod,
        "etype": etype,
        "sev": sev,
        "sev_meta": sev_meta,
        "tactic_id": tactic_id,
        "tech_id": tech_id,
        "tech_name": tech_name,
        "ts_iso": ts_iso,
        "ts_epoch": ts_epoch,
        "src_ip": str(ad.get("src_ip") or ""),
        "summary": str(ad.get("summary") or etype),
        "uri": str(ad.get("trigger_uri") or "/"),
        "status": int(ad.get("trigger_status") or 0),
        "ja4h_ab": str(ad.get("ja4h_ab") or ""),
        "cohort_id": str(ad.get("cohort_id") or ""),
        "version": str(ad.get("version") or "1.1.0"),
        "hybrid_score": float(scores.get("hybrid_total", scores.get("behavioral_only", 0.0))),
        "behavioral_score": float(scores.get("behavioral_only", 0.0)),
        "deception_score": float(scores.get("deception_h1c", 0.0)),
        "ai_prob": float(scores.get("hybrid_prob", scores.get("behavioral_prob", 0.0))),
    }


def to_ocsf(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Format alert as OCSF v1.3.0 Security Finding (class_uid 2001)."""
    c = _extract_core(alert)
    time_ms = int(c["ts_epoch"] * 1000)
    uid = f"ai-edge-{c['etype']}-{c['src_ip']}-{time_ms}"
    return {
        "class_uid": 2001,
        "class_name": "Security Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200101,
        "type_name": "Security Finding: Create",
        "time": time_ms,
        "time_dt": c["ts_iso"],
        "severity_id": c["sev_meta"]["ocsf_id"],
        "severity": c["sev_meta"]["ocsf_label"],
        "status_id": 1,
        "status": "New",
        "confidence_score": int(round(c["ai_prob"] * 100)),
        "message": c["summary"],
        "metadata": {
            "version": "1.3.0",
            "product": {
                "name": "Cognitive AI Edge Detector",
                "vendor_name": "wazuh-ai-detector",
                "version": c["version"],
            },
        },
        "finding_info": {
            "uid": uid,
            "title": f"Autonomous AI Offensive Activity: {c['etype']}",
            "desc": c["summary"],
            "types": [c["etype"]],
            "analytic": {
                "name": "ai_agent_detector",
                "type": "Behavioral & Deception",
                "type_id": 2,
                "version": c["version"],
            },
            "attacks": [
                {
                    "tactic": {"uid": c["tactic_id"]},
                    "technique": {"uid": c["tech_id"], "name": c["tech_name"]},
                }
            ],
        },
        "observables": [
            {"name": "src_endpoint.ip", "type": "IP Address", "type_id": 2, "value": c["src_ip"]},
            {"name": "http_request.url.path", "type": "URL String", "type_id": 6, "value": c["uri"]},
        ],
        "src_endpoint": {"ip": c["src_ip"]},
        "http_request": {"url": {"path": c["uri"]}},
        "http_response": {"code": c["status"]},
        "unmapped": {
            "hybrid_score": c["hybrid_score"],
            "behavioral_score": c["behavioral_score"],
            "deception_score": c["deception_score"],
            "ai_probability": c["ai_prob"],
            "ja4h_ab": c["ja4h_ab"],
            "cohort_id": c["cohort_id"],
            "ashman_d": c["bimod"].get("ashman_d", 0.0),
            "sawtooth_cycles": c["bimod"].get("sawtooth_cycles", 0),
            "crift_causal_hops": c["feats"].get("crift_causal_hops", 0),
            "requests_to_detect": c["ad"].get("requests_to_detect", 0),
        },
    }


def to_ecs(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Format alert as Elastic Common Schema (ECS v8.11)."""
    c = _extract_core(alert)
    return {
        "@timestamp": c["ts_iso"],
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection", "web"],
            "type": ["indicator"],
            "module": "ai_edge_detector",
            "action": c["etype"],
            "severity": c["sev_meta"]["ecs_num"],
            "risk_score": round(c["hybrid_score"], 2),
        },
        "message": c["summary"],
        "source": {"ip": c["src_ip"]},
        "url": {"path": c["uri"]},
        "http": {"response": {"status_code": c["status"]}},
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": [c["tactic_id"]]},
            "technique": {"id": [c["tech_id"]], "name": [c["tech_name"]]},
        },
        "observer": {
            "product": "Cognitive AI Edge Detector",
            "version": c["version"],
        },
        "ai_detector": {
            "event_type": c["etype"],
            "severity": c["sev"],
            "hybrid_score": c["hybrid_score"],
            "behavioral_score": c["behavioral_score"],
            "deception_score": c["deception_score"],
            "ai_probability": c["ai_prob"],
            "ja4h_ab": c["ja4h_ab"],
            "cohort_id": c["cohort_id"],
            "ashman_d": c["bimod"].get("ashman_d", 0.0),
            "sawtooth_cycles": c["bimod"].get("sawtooth_cycles", 0),
            "crift_causal_hops": c["feats"].get("crift_causal_hops", 0),
            "requests_to_detect": c["ad"].get("requests_to_detect", 0),
        },
    }


def to_cef(alert: Dict[str, Any]) -> str:
    """Format alert as ArcSight / QRadar / Sentinel Common Event Format (CEF:0)."""
    c = _extract_core(alert)
    header = (
        f"CEF:0|WazuhAIDetector|CognitiveDefense|{_cef_escape_header(c['version'])}|"
        f"{_cef_escape_header(c['etype'])}|{_cef_escape_header(c['etype'])}|{c['sev_meta']['cef']}|"
    )
    ext_pairs = [
        ("src", c["src_ip"]),
        ("request", c["uri"]),
        ("outcome", str(c["status"])),
        ("cs1Label", "aiEventType"),
        ("cs1", c["etype"]),
        ("cs2Label", "ja4hAb"),
        ("cs2", c["ja4h_ab"] or "none"),
        ("cs3Label", "mitreTechnique"),
        ("cs3", c["tech_id"]),
        ("cfp1Label", "hybridScore"),
        ("cfp1", f"{c['hybrid_score']:.2f}"),
        ("cfp2Label", "aiProbability"),
        ("cfp2", f"{c['ai_prob']:.4f}"),
        ("cn1Label", "requestsToDetect"),
        ("cn1", str(c["ad"].get("requests_to_detect", 0))),
        ("msg", c["summary"]),
    ]
    ext = " ".join(f"{k}={_cef_escape_ext(v)}" for k, v in ext_pairs)
    return header + ext


def to_syslog_rfc5424(alert: Dict[str, Any], hostname: str = "ai-edge-detector") -> str:
    """Wrap CEF alert inside an RFC 5424 Syslog message (facility LOCAL4 = 20)."""
    c = _extract_core(alert)
    pri = 20 * 8 + c["sev_meta"]["syslog_sev"]
    cef_body = to_cef(alert)
    return f"<{pri}>1 {c['ts_iso']} {hostname} ai-agent-detector - {c['etype']} - {cef_body}"


def format_alert_line(alert: Dict[str, Any], output_format: str = "wazuh") -> str:
    fmt = (output_format or "wazuh").lower()
    if fmt == "wazuh":
        return json.dumps(alert, ensure_ascii=False)
    if fmt == "ocsf":
        return json.dumps(to_ocsf(alert), ensure_ascii=False)
    if fmt == "ecs":
        return json.dumps(to_ecs(alert), ensure_ascii=False)
    if fmt == "cef":
        return to_cef(alert)
    if fmt == "syslog":
        return to_syslog_rfc5424(alert)
    raise ValueError(f"Unsupported SIEM output format: {output_format}")


class SiemAlertDispatcher:
    """Fail-open multi-sink alert emitter (file + optional Syslog UDP/TCP + optional Webhook)."""

    def __init__(
        self,
        output_format: str = "wazuh",
        syslog_host: str = "",
        syslog_port: int = 514,
        syslog_proto: str = "udp",
        webhook_url: str = "",
        webhook_timeout: float = 2.0,
    ) -> None:
        if output_format not in SUPPORTED_FORMATS:
            raise ValueError(f"Unsupported format {output_format!r}; choose from {SUPPORTED_FORMATS}")
        self.output_format = output_format
        self.syslog_host = syslog_host.strip()
        self.syslog_port = int(syslog_port)
        self.syslog_proto = (syslog_proto or "udp").lower()
        self.webhook_url = webhook_url.strip()
        self.webhook_timeout = float(webhook_timeout)

    def format_line(self, alert: Dict[str, Any]) -> str:
        return format_alert_line(alert, self.output_format)

    def dispatch_network(self, alert: Dict[str, Any]) -> None:
        if self.syslog_host:
            msg = (to_syslog_rfc5424(alert) + "\n").encode("utf-8", errors="ignore")
            try:
                if self.syslog_proto == "tcp":
                    with socket.create_connection((self.syslog_host, self.syslog_port), timeout=1.5) as sock:
                        sock.sendall(msg)
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sock.sendto(msg, (self.syslog_host, self.syslog_port))
            except OSError:
                pass  # Fail-open: never block detection loop on network sink failure

        if self.webhook_url:
            payload_obj = (
                to_ocsf(alert)
                if self.output_format == "ocsf"
                else (to_ecs(alert) if self.output_format == "ecs" else alert)
            )
            data = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=data,
                headers={"Content-Type": "application/json", "User-Agent": "ai-edge-detector/1.1.0"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.webhook_timeout):
                    pass
            except (OSError, urllib.error.URLError):
                pass
