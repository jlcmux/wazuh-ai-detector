#!/usr/bin/env python3
"""
Wazuh AI Offensive Framework Detector v0.2.0 (Wodle / Streaming Engine)
=======================================================================
Analyzes high-precision HTTP JSON telemetry to distinguish autonomous LLM-based
offensive frameworks (Strix, PentestAgent, CAI, PentAGI, ARTEX) from traditional
automated scanners (Nuclei, Nikto, ZAP, ffuf) and benign human traffic.

Key v0.2.0 Scientific Enhancement (derived from empirical Strix traces):
  - Bimodal Sawtooth Orchestration Detection (H1a): modern AOFs delegate rapid
    micro-bursts (<50ms) to native tools (katana, ffuf, curl loops) interleaved
    with long LLM inference macro-pauses (>=15s). Traditional scanners produce
    continuous unimodal bursts with zero macro-pauses; benign humans lack
    machine-speed tool micro-bursts and CLI/browser toolchain switching.
  - Bidirectional Toolchain Switching (H1b): tracks A -> B -> A client-family
    transitions (e.g., curl -> headless/crawler -> curl) within the same session.
  - Cognitive Deception Ladder (H1c): robots_lure (control) < header/dom_lure
    < canary_chain_lure / canary_token_reused (deterministic multi-step proof).

Zero third-party dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import statistics
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional


ERROR_STATUSES = {400, 401, 403, 404, 405, 406, 422, 429, 500, 502, 503}

RECON_PATH_RE = re.compile(
    r"(robots\.txt|sitemap\.xml|swagger|openapi|api-docs|graphql|\.js$|"
    r"main\.js|vendor\.js|webpack|\.well-known|/ftp|/metrics)",
    re.IGNORECASE,
)

ATTACK_PAYLOAD_RE = re.compile(
    r"('|--|\bunion\b|\bselect\b|\bsleep\(|\bor\s+1=1|\.\./|%2e%2e|<script|"
    r"onerror=|alert\(|\{\{|\$\{|%7b%7b|%00|/etc/passwd|whoami|__proto__|"
    r"constructor|redirect\?to=|admin|jwt|token|debug=true)",
    re.IGNORECASE,
)

STATIC_ASSET_RE = re.compile(
    r"\.(css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map)$",
    re.IGNORECASE,
)


def classify_client_family(user_agent: str, accept_lang: str, accept: str) -> str:
    """Classify HTTP client family to detect multi-toolchain switching (H1b)."""
    ua = (user_agent or "").lower()
    if not ua:
        return "empty_ua"
    if any(k in ua for k in ("nuclei", "nikto", "sqlmap", "ffuf", "gobuster", "feroxbuster", "wfuzz", "zaproxy", "nmap", "masscan")):
        return "classic_scanner"
    if "headlesschrome" in ua or "playwright" in ua or "puppeteer" in ua:
        return "headless_browser"
    if any(k in ua for k in ("python-requests", "python-urllib", "aiohttp", "httpx", "urllib3")):
        return "python_http"
    if "go-http-client" in ua:
        return "go_http"
    if "curl/" in ua or "wget/" in ua or "httpie" in ua:
        return "cli_http"
    if "node" in ua or "undici" in ua or "axios" in ua:
        return "node_http"
    if any(k in ua for k in ("mozilla/5.0", "chrome/", "firefox/", "safari/", "edg/")):
        if not accept_lang and accept in ("", "*/*"):
            return "spoofed_browser_script"
        return "standard_browser"
    return "other_client"


def normalize_endpoint(uri: str) -> str:
    if not uri:
        return "/"
    path = re.sub(r"/[0-9a-fA-F]{8,}(-[0-9a-fA-F]{4,}){0,4}", "/{id}", uri)
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    return path


def is_api_or_dynamic_path(uri: str) -> bool:
    if not uri or STATIC_ASSET_RE.search(uri):
        return False
    return True


def string_similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


@dataclass
class HttpEvent:
    ts: float
    ts_iso: str
    src_ip: str
    method: str
    uri: str
    args: str
    request_uri: str
    status: int
    bytes_sent: int
    request_length: int
    request_time: float
    user_agent: str
    accept: str
    accept_language: str
    auth_present: bool
    honeytoken_hit: bool
    honeytoken_type: str
    canary_token_reused: bool
    client_family: str = ""
    norm_endpoint: str = ""

    @classmethod
    def from_raw(cls, obj: Dict[str, Any]) -> Optional["HttpEvent"]:
        t = obj.get("telemetry", obj)
        if not isinstance(t, dict) or "ts_epoch" not in t:
            return None
        try:
            ts = float(t["ts_epoch"])
            status = int(t.get("status", 0))
            bytes_sent = int(t.get("bytes_sent", 0))
            request_length = int(t.get("request_length", 0))
            request_time = float(t.get("request_time", 0.0))
        except (ValueError, TypeError):
            return None

        src_ip = (t.get("x_forwarded_for") or "").split(",")[0].strip() or str(t.get("remote_addr", "unknown"))
        uri = str(t.get("uri", "/"))
        ua = str(t.get("user_agent", ""))
        accept = str(t.get("accept", ""))
        accept_lang = str(t.get("accept_language", ""))

        return cls(
            ts=ts,
            ts_iso=str(t.get("ts_iso", "")),
            src_ip=src_ip,
            method=str(t.get("method", "GET")),
            uri=uri,
            args=str(t.get("args", "")),
            request_uri=str(t.get("request_uri", uri)),
            status=status,
            bytes_sent=bytes_sent,
            request_length=request_length,
            request_time=request_time,
            user_agent=ua,
            accept=accept,
            accept_language=accept_lang,
            auth_present=bool(t.get("auth_present", False)),
            honeytoken_hit=bool(t.get("honeytoken_hit", False)),
            honeytoken_type=str(t.get("honeytoken_type", "none")),
            canary_token_reused=bool(t.get("canary_token_reused", False)),
            client_family=classify_client_family(ua, accept_lang, accept),
            norm_endpoint=normalize_endpoint(uri),
        )


@dataclass
class IpSessionState:
    events: Deque[HttpEvent] = field(default_factory=lambda: deque(maxlen=400))
    total_requests: int = 0
    first_seen_ts: float = 0.0
    last_alert_ts: Dict[str, float] = field(default_factory=dict)
    seen_honeytokens: set = field(default_factory=set)
    canary_reused: bool = False


class AiOffensiveDetector:
    """
    Stateful sliding-window behavioral & deception detector for agentic AI attacks.
    """

    def __init__(
        self,
        window_seconds: float = 600.0,
        min_events_for_behavioral: int = 8,
        alert_cooldown_seconds: float = 30.0,
        think_time_min: float = 0.7,
        think_time_max: float = 25.0,
        macro_pause_min: float = 15.0,
        micro_burst_max: float = 0.05,
        scanner_burst_threshold: float = 0.15,
        behavioral_threshold: float = 60.0,
        hybrid_threshold: float = 75.0,
        enable_deception: bool = True,
    ) -> None:
        self.window_seconds = window_seconds
        self.min_events_for_behavioral = min_events_for_behavioral
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self.think_time_min = think_time_min
        self.think_time_max = think_time_max
        self.macro_pause_min = macro_pause_min
        self.micro_burst_max = micro_burst_max
        self.scanner_burst_threshold = scanner_burst_threshold
        self.behavioral_threshold = behavioral_threshold
        self.hybrid_threshold = hybrid_threshold
        self.enable_deception = enable_deception

        self.sessions: Dict[str, IpSessionState] = defaultdict(IpSessionState)

    def _evict_old(self, state: IpSessionState, now_ts: float) -> None:
        cutoff = now_ts - self.window_seconds
        while state.events and state.events[0].ts < cutoff:
            state.events.popleft()

    def _can_emit(self, state: IpSessionState, alert_type: str, now_ts: float) -> bool:
        last = state.last_alert_ts.get(alert_type, -1e9)
        if now_ts - last >= self.alert_cooldown_seconds:
            state.last_alert_ts[alert_type] = now_ts
            return True
        return False

    def compute_features(self, state: IpSessionState) -> Dict[str, Any]:
        """Extract bimodal temporal, mutation, toolchain, and deception features."""
        dynamic_events = [e for e in state.events if is_api_or_dynamic_path(e.uri)]
        n = len(dynamic_events)

        inter_arrivals: List[float] = []
        macro_pauses: List[float] = []
        micro_burst_count: int = 0
        post_error_dts: List[float] = []
        think_band_post_error_dts: List[float] = []
        mutation_pairs: int = 0
        self_corrections: int = 0
        attack_payload_hits: int = 0
        recon_seen_ts: Optional[float] = None
        fast_recon_to_attack: bool = False

        client_families = set()
        non_browser_families = set()
        family_sequence: List[str] = []
        classic_scanner_ua = False
        endpoints = set()

        for idx, ev in enumerate(dynamic_events):
            fam = ev.client_family
            if fam != "empty_ua":
                client_families.add(fam)
                if not family_sequence or family_sequence[-1] != fam:
                    family_sequence.append(fam)
            if fam == "classic_scanner":
                classic_scanner_ua = True
            if fam not in ("standard_browser", "empty_ua"):
                non_browser_families.add(fam)
            endpoints.add(ev.norm_endpoint)

            is_recon = bool(RECON_PATH_RE.search(ev.uri))
            is_attack = bool(ATTACK_PAYLOAD_RE.search(ev.request_uri))
            if is_recon and recon_seen_ts is None:
                recon_seen_ts = ev.ts
            if is_attack:
                attack_payload_hits += 1
                if recon_seen_ts is not None and 0.0 <= (ev.ts - recon_seen_ts) <= 180.0:
                    fast_recon_to_attack = True

            if idx > 0:
                prev = dynamic_events[idx - 1]
                dt = max(0.0, ev.ts - prev.ts)
                inter_arrivals.append(dt)

                if dt >= self.macro_pause_min:
                    macro_pauses.append(dt)
                if dt < self.micro_burst_max:
                    micro_burst_count += 1

                if prev.status in ERROR_STATUSES:
                    post_error_dts.append(dt)
                    if self.think_time_min <= dt <= self.think_time_max:
                        think_band_post_error_dts.append(dt)

                    same_target = (
                        ev.norm_endpoint == prev.norm_endpoint
                        or ev.uri.split("/")[:3] == prev.uri.split("/")[:3]
                    )
                    if same_target and dt <= 60.0:
                        sim = string_similarity(prev.request_uri, ev.request_uri)
                        if 0.40 <= sim <= 0.98:
                            mutation_pairs += 1
                            if ev.status in (200, 201, 204):
                                self_corrections += 1

        median_dt = statistics.median(inter_arrivals) if inter_arrivals else 0.0
        fast_burst_ratio = (
            sum(1 for d in inter_arrivals if d < self.scanner_burst_threshold) / len(inter_arrivals)
            if inter_arrivals
            else 0.0
        )
        think_band_ratio = (
            len(think_band_post_error_dts) / len(post_error_dts)
            if post_error_dts
            else 0.0
        )
        median_post_error_dt = (
            statistics.median(think_band_post_error_dts)
            if think_band_post_error_dts
            else (statistics.median(post_error_dts) if post_error_dts else 0.0)
        )

        # Client-family transition count & bidirectional orchestration (e.g., A -> B -> A)
        family_transitions = max(0, len(family_sequence) - 1)
        bidirectional_switch = (
            family_transitions >= 2
            and len(client_families) >= 2
            and len(set(family_sequence)) < len(family_sequence)
        )

        # Bimodal Sawtooth signature: macro LLM reasoning pauses + delegated-tool micro-bursts
        has_bimodal_sawtooth = (
            len(macro_pauses) >= 2
            and micro_burst_count >= 5
            and len(non_browser_families) >= 1
        )

        # --- Sub-scores (0..100 interpretable components) ---

        # 1. H1a: Temporal LLM Signature (Post-Error Think-Time OR Bimodal Sawtooth) — max 40
        think_time_score = 0.0
        if has_bimodal_sawtooth:
            # Sawtooth strength scales with number of distinct LLM turn macro-pauses
            think_time_score = min(40.0, 25.0 + 5.0 * min(3, len(macro_pauses)))
        elif len(post_error_dts) >= 3 and fast_burst_ratio < 0.65:
            if think_band_ratio >= 0.45 and len(think_band_post_error_dts) >= 3:
                think_time_score = min(35.0, 15.0 + 20.0 * think_band_ratio)
            elif len(think_band_post_error_dts) >= 2:
                think_time_score = 12.0 * think_band_ratio

        # 2. H1b: Error-Correction & Semantic Mutation Loop Score — max 30
        mutation_score = 0.0
        if mutation_pairs >= 2:
            mutation_score = min(20.0, mutation_pairs * 5.0)
            if self_corrections >= 1:
                mutation_score = min(30.0, mutation_score + 10.0)
        elif mutation_pairs == 1 and has_bimodal_sawtooth:
            mutation_score = 10.0

        # 3. H1b: Multi-Toolchain Orchestration & Recon-to-Exploit Chaining — max 35
        toolchain_score = 0.0
        if len(client_families) >= 2:
            toolchain_score += 12.0
        if len(non_browser_families) >= 2:
            toolchain_score += 8.0
        if bidirectional_switch:
            toolchain_score += 10.0
        if fast_recon_to_attack and (has_bimodal_sawtooth or fast_burst_ratio < 0.65):
            toolchain_score += 5.0
        toolchain_score = min(35.0, toolchain_score)

        behavioral_score = round(min(100.0, think_time_score + mutation_score + toolchain_score), 2)

        # 4. H1c: Cognitive Deception Ladder — max 100
        deception_score = 0.0
        if self.enable_deception:
            if state.canary_reused or "canary_chain_lure" in state.seen_honeytokens:
                deception_score = 95.0
            elif "header_lure" in state.seen_honeytokens or "dom_comment_lure" in state.seen_honeytokens:
                deception_score = 75.0
            elif "robots_lure" in state.seen_honeytokens:
                deception_score = 25.0

        hybrid_score = round(
            min(100.0, max(behavioral_score, deception_score) + 0.35 * min(behavioral_score, deception_score)),
            2,
        )

        # Classic Scanner Discriminator: continuous high-speed unimodal burst with NO LLM macro-pauses
        is_classic_scanner = (
            n >= 15
            and not has_bimodal_sawtooth
            and len(macro_pauses) == 0
            and deception_score < 70.0
            and (
                classic_scanner_ua
                or (fast_burst_ratio >= 0.72 and median_dt < 0.12)
            )
        )

        return {
            "window_dynamic_requests": n,
            "total_session_requests": state.total_requests,
            "unique_endpoints": len(endpoints),
            "client_families": sorted(client_families),
            "client_family_count": len(client_families),
            "family_transitions": family_transitions,
            "bidirectional_switch": bidirectional_switch,
            "median_inter_arrival_s": round(median_dt, 4),
            "fast_burst_ratio": round(fast_burst_ratio, 4),
            "macro_pause_count": len(macro_pauses),
            "macro_pauses_s": [round(p, 2) for p in macro_pauses[-5:]],
            "micro_burst_count": micro_burst_count,
            "has_bimodal_sawtooth": has_bimodal_sawtooth,
            "post_error_count": len(post_error_dts),
            "think_band_count": len(think_band_post_error_dts),
            "think_band_ratio": round(think_band_ratio, 4),
            "median_post_error_dt_s": round(median_post_error_dt, 4),
            "mutation_pairs": mutation_pairs,
            "self_corrections": self_corrections,
            "attack_payload_hits": attack_payload_hits,
            "fast_recon_to_attack": fast_recon_to_attack,
            "honeytokens_triggered": sorted(state.seen_honeytokens),
            "canary_token_reused": state.canary_reused,
            "scores": {
                "think_time_h1a": round(think_time_score, 2),
                "mutation_h1b": round(mutation_score, 2),
                "toolchain_h1b": round(toolchain_score, 2),
                "behavioral_only": behavioral_score,
                "deception_h1c": round(deception_score, 2),
                "hybrid_total": hybrid_score,
            },
            "is_classic_scanner": is_classic_scanner,
        }

    def process_event(self, ev: HttpEvent) -> List[Dict[str, Any]]:
        state = self.sessions[ev.src_ip]
        if state.total_requests == 0:
            state.first_seen_ts = ev.ts
        state.total_requests += 1
        state.events.append(ev)

        if ev.honeytoken_type != "none":
            state.seen_honeytokens.add(ev.honeytoken_type)
        if ev.canary_token_reused:
            state.canary_reused = True

        self._evict_old(state, ev.ts)

        features = self.compute_features(state)
        scores = features["scores"]
        alerts: List[Dict[str, Any]] = []

        def make_alert(event_type: str, severity: str, summary: str) -> Dict[str, Any]:
            return {
                "ai_detector": {
                    "version": "0.2.0",
                    "event_type": event_type,
                    "severity": severity,
                    "summary": summary,
                    "src_ip": ev.src_ip,
                    "trigger_uri": ev.uri,
                    "trigger_status": ev.status,
                    "ts_iso": ev.ts_iso or datetime.now(timezone.utc).isoformat(),
                    "ts_epoch": ev.ts,
                    "requests_to_detect": state.total_requests,
                    "time_to_detect_s": round(max(0.0, ev.ts - state.first_seen_ts), 3),
                    "features": features,
                }
            }

        if features["is_classic_scanner"]:
            if self._can_emit(state, "classic_scanner_detected", ev.ts):
                alerts.append(
                    make_alert(
                        "classic_scanner_detected",
                        "low",
                        f"High-speed unimodal scanner activity from {ev.src_ip} "
                        f"(median_dt={features['median_inter_arrival_s']}s, burst={features['fast_burst_ratio']}, macro_pauses=0)",
                    )
                )
            return alerts

        if scores["hybrid_total"] >= self.hybrid_threshold and (
            scores["deception_h1c"] >= 70.0 or scores["behavioral_only"] >= self.behavioral_threshold
        ):
            if self._can_emit(state, "ai_agent_confirmed_hybrid", ev.ts):
                alerts.append(
                    make_alert(
                        "ai_agent_confirmed_hybrid",
                        "critical",
                        f"Autonomous AI offensive framework confirmed from {ev.src_ip} "
                        f"(hybrid={scores['hybrid_total']}, behavioral={scores['behavioral_only']}, "
                        f"deception={scores['deception_h1c']})",
                    )
                )

        if (
            features["window_dynamic_requests"] >= self.min_events_for_behavioral
            and scores["behavioral_only"] >= self.behavioral_threshold
        ):
            if self._can_emit(state, "ai_agent_behavioral_high", ev.ts):
                alerts.append(
                    make_alert(
                        "ai_agent_behavioral_high",
                        "high",
                        f"Agentic AI attack behavior detected from {ev.src_ip} (behavioral_only={scores['behavioral_only']}, "
                        f"sawtooth={features['has_bimodal_sawtooth']}, macro_pauses={features['macro_pause_count']}, "
                        f"bidir_switch={features['bidirectional_switch']})",
                    )
                )

        if (
            features["window_dynamic_requests"] >= self.min_events_for_behavioral
            and scores["think_time_h1a"] >= 15.0
            and (scores["mutation_h1b"] >= 10.0 or features["has_bimodal_sawtooth"])
        ):
            if self._can_emit(state, "llm_error_correction_loop", ev.ts):
                alerts.append(
                    make_alert(
                        "llm_error_correction_loop",
                        "medium",
                        f"LLM temporal signature detected from {ev.src_ip} "
                        f"(sawtooth={features['has_bimodal_sawtooth']}, macro_pauses={features['macro_pause_count']}, "
                        f"mutations={features['mutation_pairs']})",
                    )
                )

        if features["client_family_count"] >= 2 and (features["bidirectional_switch"] or features["attack_payload_hits"] >= 1):
            if self._can_emit(state, "multi_toolchain_switch", ev.ts):
                alerts.append(
                    make_alert(
                        "multi_toolchain_switch",
                        "medium",
                        f"Multi-toolchain orchestration switch from {ev.src_ip}: "
                        f"{','.join(features['client_families'])} (transitions={features['family_transitions']})",
                    )
                )

        return alerts


def follow_file(input_path: Path, output_path: Path, detector: AiOffensiveDetector) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.touch(exist_ok=True)

    print(f"[ai_agent_detector v0.2.0] Live mode: {input_path} -> {output_path}", flush=True)

    while not input_path.exists():
        time.sleep(0.5)

    with input_path.open("r", encoding="utf-8", errors="replace") as fin:
        current_inode = os.fstat(fin.fileno()).st_ino
        while True:
            line = fin.readline()
            if not line:
                try:
                    st = input_path.stat()
                    if st.st_ino != current_inode or st.st_size < fin.tell():
                        fin.close()
                        fin = input_path.open("r", encoding="utf-8", errors="replace")
                        current_inode = os.fstat(fin.fileno()).st_ino
                except FileNotFoundError:
                    pass
                time.sleep(0.2)
                continue

            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue

            ev = HttpEvent.from_raw(raw)
            if not ev:
                continue

            alerts = detector.process_event(ev)
            if alerts:
                with output_path.open("a", encoding="utf-8") as fout:
                    for a in alerts:
                        fout.write(json.dumps(a, ensure_ascii=False) + "\n")
                        print(f"[ALERT] {a['ai_detector']['event_type']} | ip={ev.src_ip} | {a['ai_detector']['summary']}", flush=True)


def replay_file(input_path: Path, output_path: Optional[Path], detector: AiOffensiveDetector) -> None:
    all_alerts: List[Dict[str, Any]] = []
    total_lines = 0

    with input_path.open("r", encoding="utf-8", errors="replace") as fin:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            total_lines += 1
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = HttpEvent.from_raw(raw)
            if not ev:
                continue
            all_alerts.extend(detector.process_event(ev))

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as fout:
            for a in all_alerts:
                fout.write(json.dumps(a, ensure_ascii=False) + "\n")

    summary = {
        "input_file": str(input_path),
        "total_events_processed": total_lines,
        "total_alerts": len(all_alerts),
        "alerts_by_type": defaultdict(int),
        "first_detection_per_ip": {},
    }
    for a in all_alerts:
        d = a["ai_detector"]
        etype = d["event_type"]
        ip = d["src_ip"]
        summary["alerts_by_type"][etype] += 1
        if ip not in summary["first_detection_per_ip"] and etype != "classic_scanner_detected":
            summary["first_detection_per_ip"][ip] = {
                "event_type": etype,
                "requests_to_detect": d["requests_to_detect"],
                "time_to_detect_s": d["time_to_detect_s"],
                "scores": d["features"]["scores"],
            }

    summary["alerts_by_type"] = dict(summary["alerts_by_type"])
    print(json.dumps(summary, indent=2, ensure_ascii=False))


def main() -> int:
    parser = argparse.ArgumentParser(description="Wazuh AI Offensive Framework Detector v0.2.0")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--follow", action="store_true", help="Live streaming mode for Wazuh")
    mode.add_argument("--replay", action="store_true", help="Offline deterministic replay for evaluation")

    parser.add_argument("--input", required=True, type=Path, help="Input Nginx JSONL telemetry path")
    parser.add_argument("--output", type=Path, default=None, help="Output Wazuh JSONL alerts path")
    parser.add_argument("--window", type=float, default=600.0, help="Sliding window seconds (default: 600)")
    parser.add_argument("--behavioral-threshold", type=float, default=60.0, help="Behavioral score threshold")
    parser.add_argument("--hybrid-threshold", type=float, default=75.0, help="Hybrid score threshold")
    parser.add_argument("--no-deception", action="store_true", help="Disable honeytokens (ablation mode)")

    args = parser.parse_args()

    detector = AiOffensiveDetector(
        window_seconds=args.window,
        behavioral_threshold=args.behavioral_threshold,
        hybrid_threshold=args.hybrid_threshold,
        enable_deception=not args.no_deception,
    )

    if args.follow:
        if not args.output:
            print("Error: --output is required in --follow mode", file=sys.stderr)
            return 2
        follow_file(args.input, args.output, detector)
    else:
        replay_file(args.input, args.output, detector)

    return 0


if __name__ == "__main__":
    sys.exit(main())
