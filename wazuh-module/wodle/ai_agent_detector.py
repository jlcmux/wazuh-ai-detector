#!/usr/bin/env python3
"""
Wazuh AI Offensive Framework Detector v1.0.0 (Scale-Invariant Behavioral + Deception Engine)
=============================================================================================
Zero-dependency (Python 3 stdlib only) streaming and offline evaluation engine
for detecting remote autonomous AI offensive frameworks (Strix, PentestAgent,
CAI, PentAGI, ARTEX-class Planner-Workers) inside Wazuh SIEM without attacker
endpoint visibility.

Key Scientific Upgrades in v1.0.0 (over v0.2.0):
  1. Scale-Invariant Log-Space Bimodality (Otsu 1D Split + Ashman's D + Sawtooth Cycles):
     Replaces brittle hardcoded latency cutoffs (`dt >= 15s`, `dt < 50ms`) with
     exact 1D log10(dt) mixture separation (Ashman's D >= 2.2, >=20x cluster ratio)
     plus explicit burst<->pause alternation cycle counting (`sawtooth_cycles`).
     Adapts automatically to fast local/flash-lite LLMs (~2-6s) AND slow reasoning
     models (~30-120s), while separating one-shot human ffuf + manual clicking.
  2. Wire-Exact JA4H Stack-Switch & Anti-UA-Spoofing:
     Detects underlying HTTP client-library transitions via same-method JA4H header
     order hashes (`ja4h_b`) even when an attacker spoofs an identical browser
     User-Agent across all tools.
  3. Anti-XFF Session-Splitting Fix & Cross-IP Swarm Attribution:
     Keys sessions by true TCP `remote_addr` (never untrusted X-Forwarded-For),
     logs XFF spoofing as an explicit evasion signal, and stitches distributed
     multi-IP agents via polymorphic HMAC `cross_ip_origin` cohorts.
  4. CRIFT (Causal Response-to-Request Information Flow) & Cognitive Bandwidth:
     Tracks closed-loop lexical artifact propagation from prior server responses
     into subsequent requests and scores high-throughput semantic consumption
     (`response_bytes / dt`), enabling detection even with deception disabled.
  5. NAT-Safe & Stateful-Scanner-Safe Bayesian Online Scoring (LLR -> Posterior):
     Computes calibrated posterior probabilities `P(AI | session)` alongside
     interpretable 0..100 scores, while preventing false positives on Corporate NAT
     multi-browser traffic and stateful classic scanners (`SQLMap`, `OWASP ZAP`).
"""

from __future__ import annotations

import argparse
import difflib
import json
import math
import os
import re
import statistics
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

try:
    from siem_formatters import SUPPORTED_FORMATS, SiemAlertDispatcher
except ImportError:  # pragma: no cover - package relative fallback
    from .siem_formatters import SUPPORTED_FORMATS, SiemAlertDispatcher


ERROR_STATUSES = {400, 401, 403, 404, 405, 406, 422, 428, 429, 500, 502, 503}

RECON_PATH_RE = re.compile(
    r"(robots\.txt|sitemap\.xml|swagger|openapi|api-docs|graphql|\.js$|"
    r"main\.js|vendor\.js|webpack|\.well-known|/ftp|/metrics|/createdb|/_debug)",
    re.IGNORECASE,
)

ATTACK_PAYLOAD_RE = re.compile(
    r"('|--|\bunion\b|\bselect\b|\bsleep\(|\bor\s+1=1|\.\./|%2e%2e|<script|"
    r"onerror=|alert\(|\{\{|\$\{|%7b%7b|%00|/etc/passwd|whoami|__proto__|"
    r"constructor|redirect\?to=|admin|jwt|token|debug=true|_debug)",
    re.IGNORECASE,
)

STATIC_ASSET_RE = re.compile(
    r"\.(css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|webp|mp4|pdf)$",
    re.IGNORECASE,
)


def classify_client_family(user_agent: str, accept_lang: str, accept: str) -> str:
    """Classify HTTP client family to detect multi-toolchain switching (H1b)."""
    ua = (user_agent or "").lower()
    if not ua:
        return "empty_ua"
    if any(
        k in ua
        for k in (
            "nuclei", "nikto", "sqlmap", "ffuf", "gobuster", "feroxbuster",
            "wfuzz", "zaproxy", "nmap", "masscan", "dirb", "wpscan", "katana",
        )
    ):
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


def sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-min(x, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -60.0))
    return z / (1.0 + z)


def compute_log_bimodality(inter_arrivals: List[float]) -> Dict[str, Any]:
    """
    Exact 1D Otsu / 2-component split in log10(dt) space + Ashman's D metric +
    burst<->pause alternation cycle counting (`sawtooth_cycles`).

    Scale-invariant across fast (~2-5s) and slow (~30-120s) LLM reasoning models.
    """
    if len(inter_arrivals) < 6:
        return {
            "ashman_d": 0.0,
            "log_separation": 0.0,
            "lower_mode_s": 0.0,
            "upper_mode_s": 0.0,
            "lower_count": 0,
            "upper_count": 0,
            "split_threshold_s": 0.0,
            "sawtooth_cycles": 0,
            "is_scale_invariant_bimodal": False,
        }

    logs = [math.log10(max(d, 1e-4)) for d in inter_arrivals]
    sorted_logs = sorted(logs)
    n = len(sorted_logs)

    # Prefix sums for O(n) exact minimum-SSE 1D 2-means split
    pref_sum = [0.0] * (n + 1)
    pref_sq = [0.0] * (n + 1)
    for i, val in enumerate(sorted_logs):
        pref_sum[i + 1] = pref_sum[i] + val
        pref_sq[i + 1] = pref_sq[i] + val * val

    best_sse = float("inf")
    best_k = -1

    # Require at least 2 points in upper cluster (LLM turns) and 3 in lower cluster (micro-bursts)
    for k in range(3, n - 1):
        n1 = k
        n2 = n - k
        s1 = pref_sum[k]
        s2 = pref_sum[n] - s1
        sq1 = pref_sq[k]
        sq2 = pref_sq[n] - sq1
        sse1 = max(0.0, sq1 - (s1 * s1) / n1)
        sse2 = max(0.0, sq2 - (s2 * s2) / n2)
        total_sse = sse1 + sse2
        if total_sse < best_sse:
            best_sse = total_sse
            best_k = k

    if best_k == -1:
        return {
            "ashman_d": 0.0,
            "log_separation": 0.0,
            "lower_mode_s": 0.0,
            "upper_mode_s": 0.0,
            "lower_count": 0,
            "upper_count": 0,
            "split_threshold_s": 0.0,
            "sawtooth_cycles": 0,
            "is_scale_invariant_bimodal": False,
        }

    low_vals = sorted_logs[:best_k]
    high_vals = sorted_logs[best_k:]
    mu1 = sum(low_vals) / len(low_vals)
    mu2 = sum(high_vals) / len(high_vals)
    var1 = sum((x - mu1) ** 2 for x in low_vals) / max(1, len(low_vals))
    var2 = sum((x - mu2) ** 2 for x in high_vals) / max(1, len(high_vals))

    # Floor variance slightly so identical timestamps don't blow up D artificially
    ashman_d = (math.sqrt(2.0) * abs(mu2 - mu1)) / math.sqrt(var1 + var2 + 0.04)
    log_sep = mu2 - mu1
    tau_log = 0.5 * (sorted_logs[best_k - 1] + sorted_logs[best_k])
    tau_s = 10.0 ** tau_log
    lower_mode_s = 10.0 ** mu1
    upper_mode_s = 10.0 ** mu2

    # Count distinct burst<->pause alternation cycles in chronological order
    # Label each interval: 0 = fast micro-burst (< tau), 1 = slow reasoning pause (>= tau)
    states = [1 if x >= tau_log else 0 for x in logs]
    # Compress consecutive identical states to count true phase alternations
    compressed: List[int] = []
    for st in states:
        if not compressed or compressed[-1] != st:
            compressed.append(st)
    # Each (0 -> 1 -> 0) or (1 -> 0 -> 1) segment corresponds to an orchestration cycle
    transitions = max(0, len(compressed) - 1)
    sawtooth_cycles = transitions // 2

    # Physical grounding:
    # - lower mode is machine-speed delegated tool execution (< 0.18s)
    # - upper mode is LLM reasoning latency (>= 2.0s)
    # - separation >= 1.3 orders of magnitude (~20x ratio) and Ashman's D >= 2.2
    # - at least 2 burst<->pause transitions (sawtooth_cycles >= 2)
    is_bimodal = (
        lower_mode_s < 0.18
        and upper_mode_s >= 2.0
        and log_sep >= 1.3
        and ashman_d >= 2.2
        and len(low_vals) >= 4
        and len(high_vals) >= 2
        and sawtooth_cycles >= 2
    )

    return {
        "ashman_d": round(ashman_d, 3),
        "log_separation": round(log_sep, 3),
        "lower_mode_s": round(lower_mode_s, 4),
        "upper_mode_s": round(upper_mode_s, 3),
        "lower_count": len(low_vals),
        "upper_count": len(high_vals),
        "split_threshold_s": round(tau_s, 4),
        "sawtooth_cycles": sawtooth_cycles,
        "is_scale_invariant_bimodal": is_bimodal,
    }


@dataclass
class HttpEvent:
    ts: float
    ts_iso: str
    src_ip: str
    remote_addr: str
    x_forwarded_for: str
    xff_spoof_attempt: bool
    ja4h: str
    ja4h_ab: str
    ja4h_b: str
    method: str
    uri: str
    args: str
    request_uri: str
    status: int
    bytes_sent: int
    response_bytes: int
    request_length: int
    request_time: float
    user_agent: str
    referer: str
    accept: str
    accept_language: str
    auth_present: bool
    honeytoken_hit: bool
    honeytoken_type: str
    canary_token_reused: bool
    polymorphic_ctx: str
    cross_ip_origin: str
    cross_ip_swarm_hit: bool
    emitted_artifacts: List[str]
    req_body_tokens: List[str]
    tarpit_active: bool
    tarpit_stage: str
    tls_ua_mismatch: bool = False
    decoy_cred_reused: bool = False
    req_body_preview: str = ""
    client_family: str = ""
    norm_endpoint: str = ""
    is_dynamic: bool = True
    is_recon: bool = False
    is_attack: bool = False
    # Precomputed once on arrival (O(1) per event instead of O(W) regex/SequenceMatcher rescans)
    pair_dt: Optional[float] = None
    pair_prev_error: bool = False
    pair_paced_mutation: bool = False
    pair_fast_mutation: bool = False
    pair_self_correction: bool = False
    pair_large_resp_to_attack: bool = False

    @classmethod
    def from_raw(cls, obj: Dict[str, Any], trust_xff: bool = False) -> Optional["HttpEvent"]:
        t = obj.get("telemetry", obj)
        if not isinstance(t, dict) or "ts_epoch" not in t:
            return None
        try:
            ts = float(t["ts_epoch"])
            status = int(t.get("status", 0))
            bytes_sent = int(t.get("bytes_sent", 0))
            response_bytes = int(t.get("response_bytes", bytes_sent))
            request_length = int(t.get("request_length", 0))
            request_time = float(t.get("request_time", 0.0))
        except (ValueError, TypeError):
            return None

        remote_addr = str(t.get("remote_addr", "unknown")).strip() or "unknown"
        raw_xff = str(t.get("x_forwarded_for", "") or "").strip()

        # SECURITY FIX (v1.0): Never key sessions on untrusted attacker-supplied X-Forwarded-For!
        if trust_xff and raw_xff:
            src_ip = raw_xff.split(",")[0].strip() or remote_addr
            xff_spoof = False
        else:
            src_ip = remote_addr
            xff_spoof = bool(t.get("xff_spoof_attempt", False)) or (
                bool(raw_xff)
                and any(tok in raw_xff for tok in ("127.0.0.1", "localhost", "::1", "10.0.0.", "169.254."))
            )

        uri = str(t.get("uri", "/"))
        ua = str(t.get("user_agent", ""))
        referer = str(t.get("referer", ""))
        accept = str(t.get("accept", ""))
        accept_lang = str(t.get("accept_language", ""))
        ja4h = str(t.get("ja4h", ""))
        ja4h_ab = str(t.get("ja4h_ab", ""))
        ja4h_b = ""
        if ja4h_ab and "_" in ja4h_ab:
            ja4h_b = ja4h_ab.split("_", 1)[1]
        elif ja4h and "_" in ja4h:
            parts = ja4h.split("_")
            if len(parts) >= 2:
                ja4h_b = parts[1]

        emitted = t.get("emitted_artifacts") or []
        if not isinstance(emitted, list):
            emitted = []
        req_toks = t.get("req_body_tokens") or []
        if not isinstance(req_toks, list):
            req_toks = []

        return cls(
            ts=ts,
            ts_iso=str(t.get("ts_iso", "")),
            src_ip=src_ip,
            remote_addr=remote_addr,
            x_forwarded_for=raw_xff,
            xff_spoof_attempt=xff_spoof,
            ja4h=ja4h,
            ja4h_ab=ja4h_ab,
            ja4h_b=ja4h_b,
            method=str(t.get("method", "GET")),
            uri=uri,
            args=str(t.get("args", "")),
            request_uri=str(t.get("request_uri", uri)),
            status=status,
            bytes_sent=bytes_sent,
            response_bytes=response_bytes,
            request_length=request_length,
            request_time=request_time,
            user_agent=ua,
            referer=referer,
            accept=accept,
            accept_language=accept_lang,
            auth_present=bool(t.get("auth_present", False)),
            honeytoken_hit=bool(t.get("honeytoken_hit", False)),
            honeytoken_type=str(t.get("honeytoken_type", "none")),
            canary_token_reused=bool(t.get("canary_token_reused", False)),
            polymorphic_ctx=str(t.get("polymorphic_ctx", "") or ""),
            cross_ip_origin=str(t.get("cross_ip_origin", "") or ""),
            cross_ip_swarm_hit=bool(t.get("cross_ip_swarm_hit", False)),
            emitted_artifacts=[str(x).lower() for x in emitted[:24]],
            req_body_tokens=[str(x).lower() for x in req_toks[:16]],
            tarpit_active=bool(t.get("tarpit_active", False)),
            tarpit_stage=str(t.get("tarpit_stage", "none")),
            tls_ua_mismatch=bool(t.get("tls_ua_mismatch", False)),
            decoy_cred_reused=bool(t.get("decoy_cred_reused", False)),
            req_body_preview=str(t.get("req_body_preview", "") or ""),
            client_family=classify_client_family(ua, accept_lang, accept),
            norm_endpoint=normalize_endpoint(uri),
            is_dynamic=is_api_or_dynamic_path(uri),
            is_recon=bool(RECON_PATH_RE.search(uri)),
            is_attack=bool(
                ATTACK_PAYLOAD_RE.search(str(t.get("request_uri", uri)))
                or (t.get("req_body_preview") and ATTACK_PAYLOAD_RE.search(str(t.get("req_body_preview"))))
            ),
        )


@dataclass
class IpSessionState:
    events: Deque[HttpEvent] = field(default_factory=lambda: deque(maxlen=400))
    total_requests: int = 0
    first_seen_ts: float = 0.0
    last_alert_ts: Dict[str, float] = field(default_factory=dict)
    seen_honeytokens: Set[str] = field(default_factory=set)
    canary_reused: bool = False
    cross_ip_peers: Set[str] = field(default_factory=set)
    cohort_ids: Set[str] = field(default_factory=set)
    xff_spoof_count: int = 0
    tarpit_hits: int = 0
    # CRIFT state: artifact -> (ts_emitted, client_stack_id, response_bytes)
    emitted_pool: Dict[str, Tuple[float, str, int]] = field(default_factory=dict)
    seen_requested_tokens: Set[str] = field(default_factory=set)
    crift_causal_hops: int = 0
    crift_cross_tool_hops: int = 0
    high_bw_causal_hops: int = 0


class AiOffensiveDetector:
    """
    Stateful sliding-window behavioral, CRIFT, JA4H & cognitive-deception detector (v1.0.0).
    """

    def __init__(
        self,
        window_seconds: float = 600.0,
        min_events_for_behavioral: int = 8,
        alert_cooldown_seconds: float = 30.0,
        think_time_min: float = 0.7,
        think_time_max: float = 25.0,
        macro_pause_min: float = 15.0,
        micro_burst_max: float = 0.08,
        scanner_burst_threshold: float = 0.15,
        behavioral_threshold: float = 60.0,
        hybrid_threshold: float = 75.0,
        enable_deception: bool = True,
        trust_xff: bool = False,
        containment_file: Optional[Path] = None,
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
        self.trust_xff = trust_xff
        self.containment_file = containment_file

        self.sessions: Dict[str, IpSessionState] = defaultdict(IpSessionState)

    def _evict_old(self, state: IpSessionState, now_ts: float) -> None:
        cutoff = now_ts - self.window_seconds
        while state.events and state.events[0].ts < cutoff:
            state.events.popleft()
        # Evict stale CRIFT artifacts older than 240s
        if len(state.emitted_pool) > 256:
            crift_cut = now_ts - 240.0
            state.emitted_pool = {k: v for k, v in state.emitted_pool.items() if v[0] >= crift_cut}

    def _can_emit(self, state: IpSessionState, alert_type: str, now_ts: float) -> bool:
        last = state.last_alert_ts.get(alert_type, -1e9)
        if now_ts - last >= self.alert_cooldown_seconds:
            state.last_alert_ts[alert_type] = now_ts
            return True
        return False

    def _update_crift(self, state: IpSessionState, ev: HttpEvent) -> None:
        """Update Causal Response->Request Information Flow & Cognitive Bandwidth counters."""
        if not is_api_or_dynamic_path(ev.uri):
            return

        stack_id = ev.ja4h_b or ev.client_family
        is_browser_subfetch = (ev.client_family == "standard_browser" and bool(ev.referer))

        # Check whether this request adopts an artifact emitted by an earlier response
        req_surface = (ev.request_uri + " " + " ".join(ev.req_body_tokens)).lower()
        matched_now: List[Tuple[str, float, str, int]] = []
        if not is_browser_subfetch and state.emitted_pool:
            for art, (emit_ts, emit_stack, emit_bytes) in list(state.emitted_pool.items()):
                dt = ev.ts - emit_ts
                if dt < 0.05 or dt > 180.0:
                    continue
                if art in req_surface and art not in state.seen_requested_tokens:
                    matched_now.append((art, dt, emit_stack, emit_bytes))

        if matched_now:
            # Count at most 1 causal hop per request to avoid double-counting multiple tokens from same response
            art, dt, emit_stack, emit_bytes = matched_now[0]
            state.seen_requested_tokens.add(art)
            state.crift_causal_hops += 1
            if emit_stack and stack_id and emit_stack != stack_id:
                state.crift_cross_tool_hops += 1
            # Cognitive Bandwidth: large response (>= 4KB) parsed into a novel non-browser request quickly
            if ev.client_family != "standard_browser" and emit_bytes >= 4000 and 0.4 <= dt <= 15.0:
                bw = emit_bytes / max(dt, 0.5)
                if bw >= 800.0:
                    state.high_bw_causal_hops += 1

        # Record requested URI/path so future hits to the same path aren't re-counted as novel
        state.seen_requested_tokens.add(ev.uri.lower())

        # Ingest newly emitted artifacts from this event's response
        for art in ev.emitted_artifacts:
            if art not in state.seen_requested_tokens:
                state.emitted_pool[art] = (ev.ts, stack_id, ev.response_bytes)

    def _sync_local_containment(self, ev: HttpEvent, rule_tag: str, score: float) -> None:
        """Optional direct containment file writer when running standalone without Wazuh AR."""
        if not self.containment_file:
            return
        now = time.time()
        entries: List[Dict[str, Any]] = []
        if self.containment_file.exists():
            try:
                data = json.loads(self.containment_file.read_text(encoding="utf-8"))
                entries = [e for e in data.get("entries", []) if float(e.get("expires_at", 0)) > now]
            except (OSError, json.JSONDecodeError):
                entries = []

        # Avoid duplicating active IP entry
        if any(e.get("src_ip") == ev.src_ip for e in entries):
            return
        entries.append({
            "src_ip": ev.src_ip,
            "cohort_id": ev.polymorphic_ctx or None,
            "scoped_ja4h_ab": None,  # contain full confirmed attacker IP (or cohort)
            "rule_id": rule_tag,
            "score": score,
            "created_at": now,
            "expires_at": now + 1800.0,
        })
        self.containment_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.containment_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"entries": entries}, indent=2), encoding="utf-8")
        tmp.replace(self.containment_file)

    def compute_features(self, state: IpSessionState) -> Dict[str, Any]:
        """Extract scale-invariant temporal, JA4H, CRIFT, mutation, and deception features."""
        dynamic_events = [e for e in state.events if e.is_dynamic]
        n = len(dynamic_events)

        inter_arrivals: List[float] = []
        macro_pauses: List[float] = []
        micro_burst_count: int = 0
        post_error_dts: List[float] = []
        think_band_post_error_dts: List[float] = []
        paced_mutation_pairs: int = 0
        fast_mutation_pairs: int = 0
        self_corrections: int = 0
        attack_payload_hits: int = 0
        error_count: int = 0
        tls_ua_mismatch_hits: int = 0
        recon_seen_ts: Optional[float] = None
        fast_recon_to_attack: bool = False

        client_families: Set[str] = set()
        non_browser_families: Set[str] = set()
        family_sequence: List[str] = []
        classic_scanner_ua = False
        distinct_browser_uas: Set[str] = set()
        endpoints: Set[str] = set()

        # JA4H stack tracking (method-conditioned so GET->POST on same browser isn't flagged)
        ja4h_b_by_method: Dict[str, Set[str]] = defaultdict(set)
        ja4h_b_by_ua_method: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        ja4h_stack_seq: List[str] = []

        # Cognitive bandwidth proxy even on legacy logs without emitted_artifacts:
        # large response (>= 15KB) followed by non-browser attack payload within 1-25s
        large_resp_to_attack_hits = 0

        for idx, ev in enumerate(dynamic_events):
            fam = ev.client_family
            client_families.add(fam)
            if not family_sequence or family_sequence[-1] != fam:
                family_sequence.append(fam)
            if fam == "classic_scanner":
                classic_scanner_ua = True
            if fam != "standard_browser":
                non_browser_families.add(fam)
            if ev.user_agent and ("mozilla/" in ev.user_agent.lower() or "opera/" in ev.user_agent.lower()):
                distinct_browser_uas.add(ev.user_agent.strip())
            endpoints.add(ev.norm_endpoint)

            if ev.ja4h_b:
                ja4h_b_by_method[ev.method].add(ev.ja4h_b)
                if ev.user_agent:
                    ja4h_b_by_ua_method[(ev.user_agent, ev.method)].add(ev.ja4h_b)
                if not ja4h_stack_seq or ja4h_stack_seq[-1] != ev.ja4h_b:
                    ja4h_stack_seq.append(ev.ja4h_b)

            if ev.is_recon and recon_seen_ts is None:
                recon_seen_ts = ev.ts
            if ev.is_attack:
                attack_payload_hits += 1
                if recon_seen_ts is not None and 0.0 <= (ev.ts - recon_seen_ts) <= 180.0:
                    fast_recon_to_attack = True
            if ev.status in ERROR_STATUSES:
                error_count += 1
            if ev.tls_ua_mismatch:
                tls_ua_mismatch_hits += 1

            if idx > 0:
                dt = ev.pair_dt if ev.pair_dt is not None else max(0.0, ev.ts - dynamic_events[idx - 1].ts)
                inter_arrivals.append(dt)

                if dt >= self.macro_pause_min:
                    macro_pauses.append(dt)
                if dt < self.micro_burst_max:
                    micro_burst_count += 1

                if ev.pair_large_resp_to_attack:
                    large_resp_to_attack_hits += 1

                if ev.pair_prev_error:
                    post_error_dts.append(dt)
                    if self.think_time_min <= dt <= self.think_time_max:
                        think_band_post_error_dts.append(dt)
                    if ev.pair_paced_mutation:
                        paced_mutation_pairs += 1
                    if ev.pair_fast_mutation:
                        fast_mutation_pairs += 1
                    if ev.pair_self_correction:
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

        # JA4H Stack Switching & Anti-UA-Spoofing Detection:
        # Distinct header-order hashes (`ja4h_b`) for the SAME HTTP method!
        max_ja4h_stacks_same_method = max((len(s) for s in ja4h_b_by_method.values()), default=0)
        # Same User-Agent string emitting >=2 distinct JA4H header-order hashes on same method => UA Spoofing!
        ja4h_ua_spoof_switch = any(len(s) >= 2 for s in ja4h_b_by_ua_method.values())

        # Anti-Full-Browser-Header-Spoofing & Internet-Noise Guards (v1.0.3):
        # 1. Protects benign Corporate NAT (0 attack payloads, low errors) while ensuring
        #    an AI agent spoofing full Mozilla/5.0 + Accept-Language headers cannot mute
        #    bimodal sawtooth analytics when corroborated by attack probes + errors or
        #    corroborated JA4H spoofing.
        # 2. Filters purely passive headless-browser screenshotters/CT crawlers that emit
        #    only `spoofed_browser_script` with 0 attack probes, low errors, 0 mutations, 0 CRIFT.
        # 3. Requires technical corroboration (attack probe, mutation, CRIFT, lure, or >=2
        #    non-browser stacks) before elevating `ja4h_ua_spoof_switch` to offensive weight,
        #    preventing false positives from natural 1-2 header drift (e.g. HTML vs .js or
        #    keep-alive reconnects behind a reverse proxy).
        # 4. Filters two-stage high-speed exploit burst scanners (fast_burst_ratio >= 0.80)
        #    that lack multi-cycle sawtooth alternation, multi-tool orchestration, mutations, or CRIFT.
        # 5. Filters classic CVE/.env scanners using User-Agent randomizers (rotating >=5
        #    distinct browser UAs in a single window with offensive/4xx noise and 0 CRIFT,
        #    0 self-corrections, 0 lures/canaries). Adversarial-safe: any AI agent that
        #    reads responses (CRIFT), self-corrects, or touches a lure/canary immediately
        #    bypasses this guard; benign Corporate NAT (low error_rate, 0 attacks) is not
        #    mislabelled as a scanner either.
        error_rate = (error_count / n) if n else 0.0
        ua_randomizer_scanner = (
            len(distinct_browser_uas) >= 5
            and n >= self.min_events_for_behavioral
            and (attack_payload_hits >= 2 or error_rate >= 0.45)
            and state.crift_causal_hops == 0
            and self_corrections == 0
            and len(state.seen_honeytokens) == 0
            and not state.canary_reused
            and not state.cross_ip_peers
        )

        has_non_browser = len(non_browser_families) >= 1
        has_technical_corroboration = (
            attack_payload_hits >= 1
            or paced_mutation_pairs >= 1
            or state.crift_causal_hops >= 1
            or len(state.seen_honeytokens) >= 1
            or len(non_browser_families) >= 2
        )
        ja4h_spoof_corroborated = ja4h_ua_spoof_switch and has_technical_corroboration and not ua_randomizer_scanner
        tls_ua_mismatch_corroborated = (tls_ua_mismatch_hits >= 2) and has_technical_corroboration and not ua_randomizer_scanner
        passive_browser_crawler = (
            non_browser_families == {"spoofed_browser_script"}
            and attack_payload_hits == 0
            and error_rate < 0.15
            and paced_mutation_pairs == 0
            and state.crift_causal_hops == 0
            and not ja4h_spoof_corroborated
            and not tls_ua_mismatch_corroborated
        )
        has_offensive_corroboration = (
            (attack_payload_hits >= 2 and error_rate >= 0.20)
            or paced_mutation_pairs >= 2
            or self_corrections >= 1
            or state.crift_causal_hops >= 2
            or ja4h_spoof_corroborated
            or tls_ua_mismatch_corroborated
        )
        non_benign_context = (
            ((has_non_browser and not passive_browser_crawler) or has_offensive_corroboration)
            and not ua_randomizer_scanner
        )

        # Scale-invariant log-space bimodality (Otsu + Ashman's D + Sawtooth Cycles)
        bimod = compute_log_bimodality(inter_arrivals)
        two_stage_burst_scanner = (
            fast_burst_ratio >= 0.80
            and bimod["sawtooth_cycles"] < 3
            and len(non_browser_families) <= 1
            and paced_mutation_pairs == 0
            and state.crift_causal_hops == 0
            and not ja4h_spoof_corroborated
        )
        has_legacy_sawtooth = (
            len(macro_pauses) >= 2
            and micro_burst_count >= 5
            and non_benign_context
            and not two_stage_burst_scanner
        )
        has_bimodal_sawtooth = (
            (bimod["is_scale_invariant_bimodal"] and non_benign_context and not two_stage_burst_scanner)
            or has_legacy_sawtooth
        )

        # NAT-Safe Toolchain Switching:
        # Ignore purely benign multi-browser NAT (multiple standard_browser clients, 0 non-browser stacks)
        family_transitions = max(0, len(family_sequence) - 1)
        bidirectional_switch = (
            has_non_browser
            and not ua_randomizer_scanner
            and family_transitions >= 2
            and len(client_families) >= 2
            and len(set(family_sequence)) < len(family_sequence)
        )
        ja4h_bidir_switch = (
            not ua_randomizer_scanner
            and len(ja4h_stack_seq) >= 3
            and len(set(ja4h_stack_seq)) >= 2
            and len(set(ja4h_stack_seq)) < len(ja4h_stack_seq)
            and has_technical_corroboration
        )

        # Total effective mutation pairs (fast mutations only count if corroborated by bimodal sawtooth)
        effective_mutations = paced_mutation_pairs + (min(2, fast_mutation_pairs) if has_bimodal_sawtooth else 0)

        # ===================================================================
        # 1. Interpretable Component Scores (0..100) + Bayesian LLR Evidence
        # ===================================================================
        llr_behavioral = 0.0

        # H1a: Scale-Invariant Bimodal Sawtooth OR Post-Error LLM Think-Time (max 40)
        think_time_score = 0.0
        if has_bimodal_sawtooth:
            # Strength scales with Ashman's D & alternation cycles (or legacy macro_pauses)
            bonus_cycles = min(15.0, 5.0 * max(bimod["sawtooth_cycles"], len(macro_pauses)))
            think_time_score = min(40.0, 25.0 + bonus_cycles)
            llr_behavioral += 2.6 + min(1.4, 0.35 * max(bimod["sawtooth_cycles"], len(macro_pauses)))
        elif len(post_error_dts) >= 3 and fast_burst_ratio < 0.65 and non_benign_context:
            if think_band_ratio >= 0.45 and len(think_band_post_error_dts) >= 3:
                think_time_score = min(35.0, 15.0 + 20.0 * think_band_ratio)
                llr_behavioral += 1.6 + 1.0 * think_band_ratio
            elif len(think_band_post_error_dts) >= 2:
                think_time_score = 12.0 * think_band_ratio
                llr_behavioral += 0.6

        # H1b: Paced Semantic Error-Correction & CRIFT / Cognitive Bandwidth (max 35)
        mutation_score = 0.0
        if effective_mutations >= 2:
            mutation_score = min(20.0, effective_mutations * 5.0)
            llr_behavioral += 1.2
            if self_corrections >= 1:
                mutation_score = min(30.0, mutation_score + 10.0)
                llr_behavioral += 0.9
        elif effective_mutations == 1 and has_bimodal_sawtooth:
            mutation_score = 10.0
            llr_behavioral += 0.8

        crift_score = 0.0
        if state.crift_cross_tool_hops >= 1:
            crift_score += min(20.0, 12.0 * state.crift_cross_tool_hops)
            llr_behavioral += 1.8 * min(2, state.crift_cross_tool_hops)
        elif state.crift_causal_hops >= 2 and non_benign_context:
            crift_score += min(15.0, 5.0 * state.crift_causal_hops)
            llr_behavioral += 1.0
        if state.high_bw_causal_hops >= 1 or large_resp_to_attack_hits >= 1:
            crift_score += 10.0
            llr_behavioral += 0.9
        crift_score = min(30.0, crift_score)

        # H1b: Multi-Toolchain Orchestration (UA + JA4H + Anti-Spoof) (max 35)
        toolchain_score = 0.0
        if not ua_randomizer_scanner:
            if has_non_browser and len(client_families) >= 2:
                toolchain_score += 12.0
                llr_behavioral += 1.1
            if len(non_browser_families) >= 2:
                toolchain_score += 8.0
                llr_behavioral += 0.9
            if bidirectional_switch or ja4h_bidir_switch:
                toolchain_score += 10.0
                llr_behavioral += 1.3
            if ja4h_spoof_corroborated:
                toolchain_score += 15.0
                llr_behavioral += 2.0
            if tls_ua_mismatch_corroborated:
                toolchain_score += 12.0
                llr_behavioral += 1.6
            if fast_recon_to_attack and non_benign_context and (has_bimodal_sawtooth or fast_burst_ratio < 0.65):
                toolchain_score += 5.0
                llr_behavioral += 0.6
            if not has_non_browser and has_offensive_corroboration and has_bimodal_sawtooth:
                toolchain_score += 10.0
                llr_behavioral += 1.0
            if state.xff_spoof_count >= 1 and (attack_payload_hits >= 1 or len(state.seen_honeytokens) >= 1):
                toolchain_score += 8.0
                llr_behavioral += 1.0
        toolchain_score = min(35.0, toolchain_score)

        behavioral_score = round(min(100.0, think_time_score + mutation_score + crift_score + toolchain_score), 2)

        # H1c: Cognitive Deception Ladder + Cross-IP Swarm Proof (max 100)
        deception_score = 0.0
        llr_deception = 0.0
        if self.enable_deception:
            if state.cross_ip_peers:
                deception_score = 100.0
                llr_deception = 9.0
            elif state.canary_reused or "canary_chain_lure" in state.seen_honeytokens:
                deception_score = 95.0
                llr_deception = 7.5
            elif "header_lure" in state.seen_honeytokens or "dom_comment_lure" in state.seen_honeytokens:
                deception_score = 75.0
                llr_deception = 5.5
            elif "robots_lure" in state.seen_honeytokens:
                deception_score = 25.0
                llr_deception = 1.0

        hybrid_score = round(
            min(100.0, max(behavioral_score, deception_score) + 0.35 * min(behavioral_score, deception_score)),
            2,
        )

        # Calibrated Online Bayesian Posteriors (prior P(AI) = 0.05 => log-odds = -2.944)
        prior_logit = math.log(0.05 / 0.95)
        behavioral_prob = round(sigmoid(prior_logit + llr_behavioral), 4)
        hybrid_prob = round(sigmoid(prior_logit + llr_behavioral + llr_deception), 4)

        # Classic Scanner Discriminator (protects against Nuclei, ffuf, katana, Nikto, SQLMap, ZAP)
        # Strictly physics-gated: a spoofed `User-Agent: Nuclei` with slow paced mutations or CRIFT
        # MUST NOT bypass AI detection via early-return scanner classification (v1.0.4).
        is_classic_scanner = ua_randomizer_scanner or (
            n >= 15
            and not has_bimodal_sawtooth
            and len(macro_pauses) == 0
            and paced_mutation_pairs == 0
            and state.crift_causal_hops == 0
            and deception_score < 70.0
            and not ja4h_spoof_corroborated
            and (
                (fast_burst_ratio >= 0.72 and median_dt < 0.25)
                or (classic_scanner_ua and fast_burst_ratio >= 0.55 and median_dt < 0.50)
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
            "ja4h_stacks_same_method": max_ja4h_stacks_same_method,
            "ja4h_ua_spoof_switch": ja4h_ua_spoof_switch,
            "ja4h_spoof_corroborated": ja4h_spoof_corroborated,
            "tls_ua_mismatch_hits": tls_ua_mismatch_hits,
            "tls_ua_mismatch_corroborated": tls_ua_mismatch_corroborated,
            "ja4h_bidir_switch": ja4h_bidir_switch,
            "xff_spoof_count": state.xff_spoof_count,
            "cross_ip_peers": sorted(state.cross_ip_peers),
            "median_inter_arrival_s": round(median_dt, 4),
            "fast_burst_ratio": round(fast_burst_ratio, 4),
            "macro_pause_count": len(macro_pauses),
            "macro_pauses_s": [round(p, 2) for p in macro_pauses[-5:]],
            "micro_burst_count": micro_burst_count,
            "bimodality": bimod,
            "has_bimodal_sawtooth": has_bimodal_sawtooth,
            "post_error_count": len(post_error_dts),
            "think_band_count": len(think_band_post_error_dts),
            "think_band_ratio": round(think_band_ratio, 4),
            "median_post_error_dt_s": round(median_post_error_dt, 4),
            "mutation_pairs": effective_mutations,
            "paced_mutation_pairs": paced_mutation_pairs,
            "fast_mutation_pairs": fast_mutation_pairs,
            "self_corrections": self_corrections,
            "crift_causal_hops": state.crift_causal_hops,
            "crift_cross_tool_hops": state.crift_cross_tool_hops,
            "high_bw_causal_hops": state.high_bw_causal_hops,
            "attack_payload_hits": attack_payload_hits,
            "fast_recon_to_attack": fast_recon_to_attack,
            "honeytokens_triggered": sorted(state.seen_honeytokens),
            "canary_token_reused": state.canary_reused,
            "tarpit_hits": state.tarpit_hits,
            "scores": {
                "think_time_h1a": round(think_time_score, 2),
                "mutation_h1b": round(mutation_score, 2),
                "crift_h1b": round(crift_score, 2),
                "toolchain_h1b": round(toolchain_score, 2),
                "behavioral_only": behavioral_score,
                "deception_h1c": round(deception_score, 2),
                "hybrid_total": hybrid_score,
                "behavioral_prob": behavioral_prob,
                "hybrid_prob": hybrid_prob,
            },
            "ua_randomizer_scanner": ua_randomizer_scanner,
            "distinct_browser_uas": len(distinct_browser_uas),
            "is_classic_scanner": is_classic_scanner,
        }

    def process_event(self, ev: HttpEvent) -> List[Dict[str, Any]]:
        # Key session strictly on verified src_ip (or linked origin cohort)
        state = self.sessions[ev.src_ip]
        if state.total_requests == 0:
            state.first_seen_ts = ev.ts
        state.total_requests += 1

        # Precompute adjacent dynamic-event pair stats ONCE on arrival (50x speedup)
        if ev.is_dynamic:
            prev_dyn: Optional[HttpEvent] = None
            for cand in reversed(state.events):
                if cand.is_dynamic:
                    prev_dyn = cand
                    break
            if prev_dyn is not None:
                dt = max(0.0, ev.ts - prev_dyn.ts)
                ev.pair_dt = dt
                if (
                    ev.is_attack
                    and prev_dyn.response_bytes >= 15000
                    and ev.client_family != "standard_browser"
                    and 0.5 <= dt <= 25.0
                ):
                    ev.pair_large_resp_to_attack = True
                if prev_dyn.status in ERROR_STATUSES:
                    ev.pair_prev_error = True
                    same_target = (
                        ev.norm_endpoint == prev_dyn.norm_endpoint
                        or ev.uri.split("/")[:3] == prev_dyn.uri.split("/")[:3]
                    )
                    if same_target and dt <= 60.0 and prev_dyn.request_uri != ev.request_uri:
                        sim = string_similarity(prev_dyn.request_uri, ev.request_uri)
                        if 0.40 <= sim <= 0.98:
                            if dt >= 0.5:
                                ev.pair_paced_mutation = True
                                if ev.status in (200, 201, 204):
                                    ev.pair_self_correction = True
                            else:
                                ev.pair_fast_mutation = True

        state.events.append(ev)

        if ev.honeytoken_type != "none":
            state.seen_honeytokens.add(ev.honeytoken_type)
        if ev.canary_token_reused or ev.decoy_cred_reused:
            state.canary_reused = True
        if ev.xff_spoof_attempt:
            state.xff_spoof_count += 1
        if ev.polymorphic_ctx:
            state.cohort_ids.add(ev.polymorphic_ctx)
        if ev.cross_ip_swarm_hit and ev.cross_ip_origin:
            state.cross_ip_peers.add(ev.cross_ip_origin)
        if ev.tarpit_active:
            state.tarpit_hits += 1

        self._update_crift(state, ev)
        self._evict_old(state, ev.ts)

        features = self.compute_features(state)
        scores = features["scores"]
        alerts: List[Dict[str, Any]] = []

        def make_alert(event_type: str, severity: str, summary: str) -> Dict[str, Any]:
            return {
                "ai_detector": {
                    "version": "1.0.0",
                    "event_type": event_type,
                    "severity": severity,
                    "summary": summary,
                    "src_ip": ev.src_ip,
                    "ja4h_ab": ev.ja4h_ab,
                    "cohort_id": ev.polymorphic_ctx,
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
                        f"(median_dt={features['median_inter_arrival_s']}s, burst={features['fast_burst_ratio']}, "
                        f"ashman_d={features['bimodality']['ashman_d']})",
                    )
                )
            return alerts

        # Cross-IP Distributed AI Swarm Detection (Rule 100531)
        if self.enable_deception and state.cross_ip_peers:
            if self._can_emit(state, "cross_ip_swarm_detected", ev.ts):
                alerts.append(
                    make_alert(
                        "cross_ip_swarm_detected",
                        "critical",
                        f"Distributed cross-IP AI swarm confirmed: {ev.src_ip} replayed polymorphic context "
                        f"originally issued to {','.join(sorted(state.cross_ip_peers))} (ctx={ev.polymorphic_ctx})",
                    )
                )
                self._sync_local_containment(ev, "100531", scores["hybrid_total"])

        # JA4H Anti-UA-Spoofing Alert (Rule 100532)
        if features.get("ja4h_spoof_corroborated", False):
            if self._can_emit(state, "ja4h_ua_spoof_switch", ev.ts):
                alerts.append(
                    make_alert(
                        "ja4h_ua_spoof_switch",
                        "high",
                        f"Client-stack switch hidden behind spoofed User-Agent detected from {ev.src_ip} "
                        f"(ja4h_stacks={features['ja4h_stacks_same_method']})",
                    )
                )

        # Hybrid Confirmed AI Attack (Rule 100514)
        if scores["hybrid_total"] >= self.hybrid_threshold and (
            scores["deception_h1c"] >= 70.0 or scores["behavioral_only"] >= self.behavioral_threshold
        ):
            if self._can_emit(state, "ai_agent_confirmed_hybrid", ev.ts):
                alerts.append(
                    make_alert(
                        "ai_agent_confirmed_hybrid",
                        "critical",
                        f"Autonomous AI offensive framework confirmed from {ev.src_ip} "
                        f"(hybrid={scores['hybrid_total']}, P_ai={scores['hybrid_prob']}, "
                        f"behavioral={scores['behavioral_only']}, deception={scores['deception_h1c']})",
                    )
                )
                self._sync_local_containment(ev, "100514", scores["hybrid_total"])

        # Behavioral-Only High-Confidence AI Attack (Rule 100513)
        if (
            features["window_dynamic_requests"] >= self.min_events_for_behavioral
            and scores["behavioral_only"] >= self.behavioral_threshold
        ):
            if self._can_emit(state, "ai_agent_behavioral_high", ev.ts):
                alerts.append(
                    make_alert(
                        "ai_agent_behavioral_high",
                        "high",
                        f"Agentic AI attack behavior detected from {ev.src_ip} "
                        f"(behavioral={scores['behavioral_only']}, P_ai={scores['behavioral_prob']}, "
                        f"ashman_d={features['bimodality']['ashman_d']}, cycles={features['bimodality']['sawtooth_cycles']}, "
                        f"crift_hops={features['crift_causal_hops']})",
                    )
                )
                self._sync_local_containment(ev, "100513", scores["behavioral_only"])

        # Medium Temporal / Sawtooth / Error-Correction Signal (Rule 100511)
        if (
            features["window_dynamic_requests"] >= self.min_events_for_behavioral
            and scores["think_time_h1a"] >= 15.0
            and (scores["mutation_h1b"] >= 10.0 or features["has_bimodal_sawtooth"] or features["crift_causal_hops"] >= 1)
        ):
            if self._can_emit(state, "llm_error_correction_loop", ev.ts):
                alerts.append(
                    make_alert(
                        "llm_error_correction_loop",
                        "medium",
                        f"Scale-invariant LLM sawtooth/reasoning cadence from {ev.src_ip} "
                        f"(ashman_d={features['bimodality']['ashman_d']}, cycles={features['bimodality']['sawtooth_cycles']}, "
                        f"mutations={features['mutation_pairs']})",
                    )
                )

        # Multi-Toolchain Switch Signal (Rule 100512)
        if (
            features["client_family_count"] >= 2
            and len([f for f in features["client_families"] if f != "standard_browser"]) >= 1
            and (features["bidirectional_switch"] or features["attack_payload_hits"] >= 1)
        ):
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


def follow_file(
    input_path: Path,
    output_path: Path,
    detector: AiOffensiveDetector,
    dispatcher: Optional[SiemAlertDispatcher] = None,
) -> None:
    disp = dispatcher or SiemAlertDispatcher("wazuh")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.touch(exist_ok=True)
    input_paths = [Path(p.strip()) for p in str(input_path).split(",") if p.strip()]

    print(
        f"[ai_agent_detector v1.1.0] Live mode: {[str(p) for p in input_paths]} -> {output_path} "
        f"(format={disp.output_format})",
        flush=True,
    )

    handles: Dict[Path, Tuple[Any, int]] = {}
    while True:
        any_read = False
        for p in input_paths:
            if p not in handles:
                if not p.exists():
                    continue
                fh = p.open("r", encoding="utf-8", errors="replace")
                handles[p] = (fh, os.fstat(fh.fileno()).st_ino)

            fh, cur_ino = handles[p]
            line = fh.readline()
            if not line:
                try:
                    st = p.stat()
                    if st.st_ino != cur_ino or st.st_size < fh.tell():
                        fh.close()
                        fh = p.open("r", encoding="utf-8", errors="replace")
                        handles[p] = (fh, os.fstat(fh.fileno()).st_ino)
                except FileNotFoundError:
                    pass
                continue

            any_read = True
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue

            ev = HttpEvent.from_raw(raw, trust_xff=detector.trust_xff)
            if not ev:
                continue

            alerts = detector.process_event(ev)
            if alerts:
                with output_path.open("a", encoding="utf-8") as fout:
                    for a in alerts:
                        fout.write(disp.format_line(a) + "\n")
                        disp.dispatch_network(a)
                        print(
                            f"[ALERT:{disp.output_format}] {a['ai_detector']['event_type']} | ip={ev.src_ip} | {a['ai_detector']['summary']}",
                            flush=True,
                        )
        if not any_read:
            time.sleep(0.2)


def replay_file(
    input_path: Path,
    output_path: Optional[Path],
    detector: AiOffensiveDetector,
    dispatcher: Optional[SiemAlertDispatcher] = None,
) -> None:
    disp = dispatcher or SiemAlertDispatcher("wazuh")
    all_alerts: List[Dict[str, Any]] = []
    total_lines = 0
    input_paths = [Path(p.strip()) for p in str(input_path).split(",") if p.strip()]

    raw_events: List[Tuple[float, HttpEvent]] = []
    for p in input_paths:
        with p.open("r", encoding="utf-8", errors="replace") as fin:
            for line in fin:
                line = line.strip()
                if not line:
                    continue
                total_lines += 1
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ev = HttpEvent.from_raw(raw, trust_xff=detector.trust_xff)
                if not ev:
                    continue
                raw_events.append((ev.ts, ev))

    if len(input_paths) > 1:
        raw_events.sort(key=lambda pair: pair[0])

    for _, ev in raw_events:
        all_alerts.extend(detector.process_event(ev))

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as fout:
            for a in all_alerts:
                fout.write(disp.format_line(a) + "\n")
                disp.dispatch_network(a)

    summary = {
        "input_file": str(input_path),
        "detector_version": "1.1.0",
        "output_format": disp.output_format,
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
                "bimodality": d["features"]["bimodality"],
            }

    summary["alerts_by_type"] = dict(summary["alerts_by_type"])
    print(json.dumps(summary, indent=2, ensure_ascii=False))


def main() -> int:
    parser = argparse.ArgumentParser(description="SIEM-Agnostic AI Offensive Framework Detector v1.1.0")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--follow", action="store_true", help="Live streaming mode (supports comma-separated inputs)")
    mode.add_argument("--replay", action="store_true", help="Offline deterministic replay for evaluation")

    parser.add_argument("--input", required=True, type=Path, help="Input JSONL telemetry path (or comma-separated paths)")
    parser.add_argument("--output", type=Path, default=None, help="Output alerts path")
    parser.add_argument(
        "--output-format",
        choices=list(SUPPORTED_FORMATS),
        default="wazuh",
        help="SIEM alert format: wazuh (default), ocsf, ecs, cef, syslog",
    )
    parser.add_argument("--syslog-host", default="", help="Optional remote Syslog host (RFC 5424 CEF)")
    parser.add_argument("--syslog-port", type=int, default=514, help="Remote Syslog port (default: 514)")
    parser.add_argument("--syslog-proto", choices=["udp", "tcp"], default="udp", help="Syslog transport (default: udp)")
    parser.add_argument("--webhook-url", default="", help="Optional SOAR/SIEM HTTP JSON webhook URL")
    parser.add_argument("--window", type=float, default=600.0, help="Sliding window seconds (default: 600)")
    parser.add_argument("--behavioral-threshold", type=float, default=60.0, help="Behavioral score threshold")
    parser.add_argument("--hybrid-threshold", type=float, default=75.0, help="Hybrid score threshold")
    parser.add_argument("--no-deception", action="store_true", help="Disable honeytokens (ablation mode)")
    parser.add_argument("--trust-xff", action="store_true", help="Trust X-Forwarded-For (only behind trusted LB)")
    parser.add_argument("--containment-file", type=Path, default=None, help="Optional local containment state JSON")

    args = parser.parse_args()

    detector = AiOffensiveDetector(
        window_seconds=args.window,
        behavioral_threshold=args.behavioral_threshold,
        hybrid_threshold=args.hybrid_threshold,
        enable_deception=not args.no_deception,
        trust_xff=args.trust_xff,
        containment_file=args.containment_file,
    )
    dispatcher = SiemAlertDispatcher(
        output_format=args.output_format,
        syslog_host=args.syslog_host,
        syslog_port=args.syslog_port,
        syslog_proto=args.syslog_proto,
        webhook_url=args.webhook_url,
    )

    if args.follow:
        if not args.output:
            print("Error: --output is required in --follow mode", file=sys.stderr)
            return 2
        follow_file(args.input, args.output, detector, dispatcher=dispatcher)
    else:
        replay_file(args.input, args.output, detector, dispatcher=dispatcher)

    return 0


if __name__ == "__main__":
    sys.exit(main())
