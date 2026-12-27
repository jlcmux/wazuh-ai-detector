#!/usr/bin/env python3
"""
Wazuh Active Response v4.x: Stateful Cognitive API Tarpit Enforcer
==================================================================
Invoked automatically by Wazuh Manager on high-confidence autonomous AI alerts
(Rules 100504, 100505, 100506, 100513, 100514, 100531).

Instead of terminating connections with a brittle firewall block (`firewall-drop`)
that notifies the adversary to rotate IPs, this Active Response registers the
confirmed AI session (`src_ip` + optional polymorphic `cohort_id`) into the
shared containment file read by `cognitive_gateway.py`, seamlessly engaging the
Stateful Cognitive API Tarpit ("Token Drain") for the configured TTL.

Implements the official Wazuh v4.x stateful Active Response JSON stdin/stdout
protocol (`add` / `delete` commands with `check_keys` handshake).
Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List


CONTAINMENT_FILE = Path(
    os.environ.get("AI_CONTAINMENT_FILE", "/var/log/ai-detector/containment_state.json")
)
AR_LOG_FILE = Path(
    os.environ.get("WAZUH_AR_LOG", "/var/ossec/logs/active-responses.log")
)
DEFAULT_TTL_SECONDS = int(os.environ.get("AI_TARPIT_TTL", "1800"))


def log_ar(msg: str) -> None:
    ts = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime())
    line = f"{ts} ai-cognitive-tarpit: {msg}\n"
    try:
        AR_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AR_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass


def load_entries() -> List[Dict[str, Any]]:
    now = time.time()
    if not CONTAINMENT_FILE.exists():
        return []
    try:
        data = json.loads(CONTAINMENT_FILE.read_text(encoding="utf-8"))
        return [e for e in data.get("entries", []) if float(e.get("expires_at", 0)) > now]
    except (OSError, json.JSONDecodeError):
        return []


def save_entries(entries: List[Dict[str, Any]]) -> None:
    CONTAINMENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONTAINMENT_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"entries": entries}, indent=2), encoding="utf-8")
    tmp.replace(CONTAINMENT_FILE)


def extract_target(alert: Dict[str, Any]) -> Dict[str, str]:
    data = alert.get("data", {}) if isinstance(alert, dict) else {}
    ai_det = data.get("ai_detector", {}) if isinstance(data, dict) else {}
    telem = data.get("telemetry", {}) if isinstance(data, dict) else {}
    rule = alert.get("rule", {}) if isinstance(alert, dict) else {}

    src_ip = (
        str(ai_det.get("src_ip") or "")
        or str(telem.get("remote_addr") or "")
        or str(data.get("srcip") or "")
    ).strip()
    cohort_id = (
        str(ai_det.get("cohort_id") or "")
        or str(telem.get("polymorphic_ctx") or "")
    ).strip()
    ja4h_ab = (
        str(ai_det.get("ja4h_ab") or "")
        or str(telem.get("ja4h_ab") or "")
    ).strip()
    rule_id = str(rule.get("id") or "wazuh_ar")
    return {
        "src_ip": src_ip,
        "cohort_id": cohort_id,
        "ja4h_ab": ja4h_ab,
        "rule_id": rule_id,
    }


def main() -> int:
    raw = sys.stdin.readline()
    if not raw:
        return 0
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError:
        log_ar("invalid JSON on stdin")
        return 1

    command = str(msg.get("command", "")).lower()
    params = msg.get("parameters", {}) if isinstance(msg.get("parameters"), dict) else {}
    alert = params.get("alert", {}) if isinstance(params.get("alert"), dict) else {}
    target = extract_target(alert)

    if not target["src_ip"] and not target["cohort_id"]:
        log_ar(f"no src_ip/cohort_id in alert (cmd={command}); skipping")
        return 0

    if command == "add":
        # Wazuh v4.x stateful AR handshake: send check_keys and await continue/abort
        check_payload = {
            "version": 1,
            "origin": {"name": "ai-cognitive-tarpit", "module": "active-response"},
            "command": "check_keys",
            "parameters": {"keys": [target["src_ip"] or target["cohort_id"]]},
        }
        sys.stdout.write(json.dumps(check_payload) + "\n")
        sys.stdout.flush()

        resp_line = sys.stdin.readline()
        if resp_line:
            try:
                resp = json.loads(resp_line)
                if str(resp.get("command", "")).lower() == "abort":
                    log_ar(f"aborted by wazuh-execd for {target['src_ip']}")
                    return 0
            except json.JSONDecodeError:
                pass

        entries = load_entries()
        now = time.time()
        # Update or insert entry
        entries = [
            e for e in entries
            if not (e.get("src_ip") == target["src_ip"] and e.get("cohort_id") == (target["cohort_id"] or None))
        ]
        entries.append({
            "src_ip": target["src_ip"] or None,
            "cohort_id": target["cohort_id"] or None,
            "scoped_ja4h_ab": None,
            "rule_id": target["rule_id"],
            "created_at": now,
            "expires_at": now + DEFAULT_TTL_SECONDS,
        })
        save_entries(entries)
        log_ar(
            f"CONTAINED src_ip={target['src_ip']} cohort={target['cohort_id']} "
            f"rule={target['rule_id']} ttl={DEFAULT_TTL_SECONDS}s"
        )
        return 0

    if command == "delete":
        entries = load_entries()
        filtered = [
            e for e in entries
            if e.get("src_ip") != target["src_ip"]
            and (not target["cohort_id"] or e.get("cohort_id") != target["cohort_id"])
        ]
        save_entries(filtered)
        log_ar(f"RELEASED src_ip={target['src_ip']} cohort={target['cohort_id']}")
        return 0

    log_ar(f"unknown command: {command}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
