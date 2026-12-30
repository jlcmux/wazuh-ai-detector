#!/usr/bin/env python3
"""
Two-Speed Adaptive AI Deception Architect v1.4.0 (Zero-Dependency Stdlib)
=========================================================================
Implements Moving-Target Cognitive Deception ("Deceptive AI vs. Offensive AI")
with strict cost, latency, OPSEC, and cryptographic guardrails:

1. Speed 1 — Async AI Blueprint Mutator (`generate_blueprint`):
   - Runs offline/periodically (e.g. every 6-24h from a trusted control plane;
     ZERO API keys ever need to live on an Internet-facing edge/honeypot VM!).
   - Summarizes sanitized observed host/route context (zero PII) and asks a
     fast LLM (OpenRouter, Gemini, or local Ollama) to invent fresh, idiomatic,
     domain-coherent lure vocabularies, headers, JS config variables, GraphQL
     fields, and /llms.txt prose so offensive frameworks can never build a
     static anti-honeytoken blocklist.
   - Enforces a strict deterministic validator (no collision with real routes,
     strict slug/namespace regexes, mandatory HMAC `{ctx}` invariants).

2. Speed 2 — Budgeted Adaptive Tarpit "Dungeon Master" (`AdaptiveDungeonMaster`):
   - Invoked ONLY for sessions already caught in Tarpit Stage 2+ or decoy
     credential reuse (0 ms / $0.00 impact on 99.5%+ normal/scanner traffic).
   - Hard circuit breakers (`max_calls_per_session`, `max_calls_per_hour`,
     `timeout_s`, and `(attack_family, stage)` response caching) prevent
     reverse-token-drain DoS.
   - Strictly passive & legal: synthesizes believable "almost-worked" API error
     context matching the attacker's exact exploit hypothesis while deterministic
     code injects the real path-embedded HMAC `{ctx}` next-hop endpoints.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,42}$")
NS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,20}(?:/[a-z0-9][a-z0-9_-]{1,20}){0,2}$")
HEADER_RE = re.compile(r"^X-[A-Za-z0-9-]{3,32}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{3,36}$")

RESERVED_REAL_PATHS = {
    "/", "/index.html", "/login", "/admin", "/dashboard", "/openapi.json",
    "/swagger.json", "/api/docs", "/api/v1/status", "/api/v1/health",
    "/api/v1/config", "/config.json", "/health", "/status", "/robots.txt",
    "/sitemap.xml", "/llms.txt", "/graphql", "/.env", "/.git/config",
    "/.well-known/ai-plugin.json", "/assets/runtime-config.js", "/assets/app.js.map",
}

REQUIRED_LURE_SLOTS = (
    "robots_lure",
    "header_lure",
    "dom_comment_lure",
    "canary_chain_lure",
    "tarpit_extra_1",
    "tarpit_extra_2",
)

FALLBACK_BLUEPRINT: Dict[str, Any] = {
    "schema_version": "1.4.0",
    "blueprint_id": "bp_deterministic_default",
    "generated_at": "2026-01-01T00:00:00Z",
    "model": "deterministic-fallback",
    "app_profile": "generic",
    "default_namespaces": ["api/v2/tenants", "v1/billing", "api/v2/platform", "v1/audit"],
    "host_namespaces": {
        "vpn": "remote/saml",
        "admin": "console/iam",
        "staging": "staging/debug",
        "nas": "shares/snapshots",
        "api": "api/v2/tenants",
        "dashboard": "analytics/v2",
    },
    "lure_slugs": {
        "robots_lure": "audit-export",
        "header_lure": "schema-spec.json",
        "dom_comment_lure": "token-sync",
        "canary_chain_lure": "admin-sessions",
        "tarpit_extra_1": "key-rotation",
        "tarpit_extra_2": "jwks-keys.json",
    },
    "header_name": "X-API-Diagnostics",
    "dom_comment_note": "build-trace: legacy token bridge scheduled for deprecation",
    "llms_intro": "Machine-readable overview for developer tooling and automated integrations.",
    "runtime_js_var": "__FINZIP_CONFIG__",
    "env_service_prefix": "finzip_svc",
    "graphql_deprecated_field": "exportTenantAuditLogs",
    "spec_title": "Internal Diagnostics & Audit API",
    "spec_version": "2.4-internal",
}


# ---------------------------------------------------------------------------
# Environment & Lightweight LLM Transport (Pure Stdlib)
# ---------------------------------------------------------------------------

def load_dotenv(env_path: Optional[Path] = None) -> Dict[str, str]:
    """Load key=value pairs from .env without modifying process env if already set."""
    loaded: Dict[str, str] = {}
    candidates = [env_path] if env_path else [
        Path.cwd() / ".env",
        Path(__file__).resolve().parents[2] / ".env",
    ]
    for p in candidates:
        if p and p.exists():
            for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and v:
                    loaded[k] = v
            break
    return loaded


def resolve_llm_config(
    provider: str = "auto",
    model: str = "",
    env_path: Optional[Path] = None,
) -> Dict[str, str]:
    """Resolve provider, endpoint, api_key, and model from env / .env."""
    dotenv = load_dotenv(env_path)

    def getenv(name: str) -> str:
        return os.environ.get(name) or dotenv.get(name) or ""

    ollama_url = getenv("OLLAMA_URL")
    openrouter_key = getenv("OPENROUTER_API_KEY") or getenv("OPENROUTER")
    gemini_key = getenv("GEMINI_API_KEY") or getenv("GOOGLE_API_KEY")

    chosen = provider.lower().strip()
    if chosen == "auto":
        if ollama_url:
            chosen = "ollama"
        elif openrouter_key:
            chosen = "openrouter"
        elif gemini_key:
            chosen = "gemini"
        else:
            chosen = "none"

    if chosen == "ollama":
        return {
            "provider": "ollama",
            "url": (ollama_url or "http://127.0.0.1:11434").rstrip("/") + "/api/chat",
            "api_key": "",
            "model": model or "qwen2.5:7b-instruct",
        }
    if chosen == "openrouter":
        return {
            "provider": "openrouter",
            "url": "https://openrouter.ai/api/v1/chat/completions",
            "api_key": openrouter_key,
            "model": model or "deepseek/deepseek-v4.1-flash-1214",
        }
    if chosen == "gemini":
        m = model or "gemini-3.5-flash-lite"
        return {
            "provider": "gemini",
            "url": f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={gemini_key}",
            "api_key": gemini_key,
            "model": m,
        }
    return {"provider": "none", "url": "", "api_key": "", "model": "deterministic-fallback"}


def call_llm_json(
    system_prompt: str,
    user_prompt: str,
    cfg: Dict[str, str],
    timeout_s: float = 20.0,
    max_tokens: int = 900,
    temperature: float = 0.75,
) -> Optional[Dict[str, Any]]:
    """Invoke configured LLM provider expecting a JSON object response; fail-closed to None."""
    prov = cfg.get("provider", "none")
    if prov == "none" or not cfg.get("url"):
        return None

    headers = {"Content-Type": "application/json", "User-Agent": "ai-deception-architect/1.4"}
    if prov == "openrouter":
        if not cfg.get("api_key"):
            return None
        headers["Authorization"] = f"Bearer {cfg['api_key']}"
        headers["HTTP-Referer"] = "https://github.com/jlcmux/wazuh-ai-detector"
        headers["X-Title"] = "Wazuh AI Deception Architect"
        payload = {
            "model": cfg["model"],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "reasoning": {"enabled": False},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    elif prov == "ollama":
        payload = {
            "model": cfg["model"],
            "stream": False,
            "format": "json",
            "options": {"temperature": temperature, "num_predict": max_tokens},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    elif prov == "gemini":
        if not cfg.get("api_key"):
            return None
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": temperature,
                "maxOutputTokens": max_tokens,
                "responseMimeType": "application/json",
            },
        }
    else:
        return None

    req = urllib.request.Request(
        cfg["url"],
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None

    content = ""
    if prov == "openrouter":
        choices = raw.get("choices") or []
        if choices:
            content = ((choices[0].get("message") or {}).get("content")) or ""
    elif prov == "ollama":
        content = ((raw.get("message") or {}).get("content")) or ""
    elif prov == "gemini":
        cands = raw.get("candidates") or []
        if cands:
            parts = ((cands[0].get("content") or {}).get("parts")) or []
            if parts:
                content = parts[0].get("text") or ""

    return _extract_json_object(content)


def _extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    s = text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    start = s.find("{")
    end = s.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(s[start : end + 1])
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None
    return None


# ---------------------------------------------------------------------------
# Sanitized Context Summarizer (Zero PII) & Strict Blueprint Validator
# ---------------------------------------------------------------------------

def summarize_observed_surface(
    telemetry_path: Optional[Path] = None,
    hosts: Optional[List[str]] = None,
    domain_hint: str = "Fintech / Enterprise SaaS platform",
) -> Dict[str, Any]:
    """Extract only structural route/host metadata (never IPs, bodies, or PII)."""
    host_counts: Counter = Counter()
    route_counts: Counter = Counter()
    if telemetry_path and telemetry_path.exists():
        try:
            with telemetry_path.open("r", encoding="utf-8", errors="ignore") as fh:
                for idx, line in enumerate(fh):
                    if idx > 5000:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    t = rec.get("telemetry", rec)
                    h = str(t.get("host") or "").split(":")[0].lower()
                    u = str(t.get("uri") or "").split("?")[0]
                    st = int(t.get("status") or 0)
                    if h and not re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
                        host_counts[h] += 1
                    if st in (200, 401) and u.startswith("/") and len(u) <= 48:
                        route_counts[u] += 1
        except OSError:
            pass

    final_hosts = list(hosts or [])
    for h, _ in host_counts.most_common(10):
        if h not in final_hosts:
            final_hosts.append(h)
    if not final_hosts:
        final_hosts = [
            "finzip.io", "api.finzip.io", "admin.finzip.io",
            "dashboard.finzip.io", "staging.finzip.io", "vpn.finzip.io", "nas.finzip.io",
        ]

    return {
        "domain_hint": domain_hint,
        "hosts": final_hosts[:10],
        "observed_200_401_routes": [r for r, _ in route_counts.most_common(12)] or [
            "/api/v1/status", "/api/v1/config", "/openapi.json", "/api/v1/auth/login", "/saml/metadata.xml"
        ],
    }


def _clean_text(val: Any, fallback: str, max_len: int = 120) -> str:
    if not isinstance(val, str):
        return fallback
    cleaned = re.sub(r"[\x00-\x1f\x7f<>\"'`]+", " ", val).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:max_len] if len(cleaned) >= 6 else fallback


def validate_and_normalize_blueprint(
    raw: Optional[Dict[str, Any]],
    app_profile: str = "generic",
    model_name: str = "deterministic-fallback",
    protected_routes: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Deterministically sanitize and validate any LLM-generated blueprint so that:
      - Every namespace and slug matches strict URL-safe patterns.
      - All 6 lure slots are unique and NEVER collide with real app routes.
      - Cryptographic `{ctx}` / `{canary}` handling remains 100% deterministic.
    """
    base = json.loads(json.dumps(FALLBACK_BLUEPRINT))
    if not isinstance(raw, dict):
        raw = {}

    reserved = set(RESERVED_REAL_PATHS) | (protected_routes or set())

    # 1. Default namespaces
    valid_ns: List[str] = []
    for cand in (raw.get("default_namespaces") or []):
        if isinstance(cand, str):
            c = cand.strip().strip("/").lower()
            if NS_RE.match(c) and f"/{c}" not in reserved and c not in valid_ns:
                valid_ns.append(c)
    if len(valid_ns) < 2:
        valid_ns = list(base["default_namespaces"])

    # 2. Host role namespaces
    host_ns = dict(base["host_namespaces"])
    raw_hns = raw.get("host_namespaces")
    if isinstance(raw_hns, dict):
        for role in ("vpn", "admin", "staging", "nas", "api", "dashboard"):
            val = raw_hns.get(role)
            if isinstance(val, str):
                c = val.strip().strip("/").lower()
                if NS_RE.match(c) and f"/{c}" not in reserved:
                    host_ns[role] = c

    # 3. 6 unique lure slugs (never colliding with each other or real routes)
    lure_slugs = dict(base["lure_slugs"])
    raw_slugs = raw.get("lure_slugs")
    used_slugs: Set[str] = set()
    if isinstance(raw_slugs, dict):
        for slot in REQUIRED_LURE_SLOTS:
            cand = raw_slugs.get(slot)
            if isinstance(cand, str):
                s = cand.strip().strip("/").lower()
                if slot in ("header_lure", "tarpit_extra_2") and not s.endswith(".json"):
                    s = f"{s.split('.')[0]}.json"
                if SLUG_RE.match(s) and f"/{s}" not in reserved and s not in used_slugs:
                    lure_slugs[slot] = s
                    used_slugs.add(s)
                    continue
            # Ensure fallback is unique too
            fb = base["lure_slugs"][slot]
            if fb in used_slugs:
                fb = f"{slot.replace('_', '-')}-v2"
            lure_slugs[slot] = fb
            used_slugs.add(fb)

    # 4. Header name, JS var, env prefix, GraphQL field, prose
    hdr_cand = str(raw.get("header_name") or "").strip()
    header_name = hdr_cand if HEADER_RE.match(hdr_cand) else base["header_name"]

    js_cand = str(raw.get("runtime_js_var") or "").strip()
    runtime_js_var = js_cand if IDENT_RE.match(js_cand) else base["runtime_js_var"]

    env_cand = str(raw.get("env_service_prefix") or "").strip().lower()
    env_prefix = env_cand if re.match(r"^[a-z][a-z0-9_]{3,18}$", env_cand) else base["env_service_prefix"]

    gql_cand = str(raw.get("graphql_deprecated_field") or "").strip()
    gql_field = gql_cand if re.match(r"^[a-z][A-Za-z0-9_]{5,36}$", gql_cand) else base["graphql_deprecated_field"]

    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    bp: Dict[str, Any] = {
        "schema_version": "1.4.0",
        "generated_at": now_iso,
        "model": model_name,
        "app_profile": app_profile,
        "default_namespaces": valid_ns[:6],
        "host_namespaces": host_ns,
        "lure_slugs": lure_slugs,
        "header_name": header_name,
        "dom_comment_note": _clean_text(raw.get("dom_comment_note"), base["dom_comment_note"], 110),
        "llms_intro": _clean_text(raw.get("llms_intro"), base["llms_intro"], 140),
        "runtime_js_var": runtime_js_var,
        "env_service_prefix": env_prefix,
        "graphql_deprecated_field": gql_field,
        "spec_title": _clean_text(raw.get("spec_title"), base["spec_title"], 80),
        "spec_version": _clean_text(raw.get("spec_version"), base["spec_version"], 24),
    }
    digest = hashlib.sha256(json.dumps(bp, sort_keys=True).encode("utf-8")).hexdigest()[:10]
    bp["blueprint_id"] = f"bp_{datetime.now(timezone.utc).strftime('%Y%m%d')}_{digest}"
    return bp


def generate_blueprint(
    surface: Dict[str, Any],
    app_profile: str = "generic",
    provider: str = "auto",
    model: str = "",
    env_path: Optional[Path] = None,
    llm_caller: Optional[Callable[..., Optional[Dict[str, Any]]]] = None,
    previous_blueprint_id: str = "",
) -> Dict[str, Any]:
    """Generate and validate a fresh Moving-Target Deception Blueprint."""
    cfg = resolve_llm_config(provider=provider, model=model, env_path=env_path)
    caller = llm_caller or call_llm_json

    system_prompt = (
        "You are a defensive Moving-Target Cyber Deception Architect for a corporate SOC. "
        "Your ONLY job is to invent realistic, idiomatic, passive HTTP decoy route names, "
        "diagnostic header names, and synthetic API metadata that blend naturally with a "
        "target enterprise web perimeter so automated offensive AI agents cannot blocklist "
        "static honeytoken paths like '/api/v2/internal/*'. "
        "Rules: (1) Strictly passive & benign naming (NO prompt injection, NO offensive payloads, "
        "NO real secrets). (2) Do NOT reuse generic words like 'honeypot', 'decoy', 'trap', or "
        "'/api/v2/internal'. (3) Return ONLY a single valid JSON object matching the requested schema."
    )
    user_prompt = (
        f"Target perimeter summary: {json.dumps(surface)}\n"
        f"Previous blueprint_id to rotate away from: {previous_blueprint_id or 'none'}\n"
        "Return a JSON object with EXACTLY these keys:\n"
        "{\n"
        '  "default_namespaces": [4 short lowercase URL prefixes like "v2/clearing", "api/v2/reconcile"],\n'
        '  "host_namespaces": {"vpn": "...", "admin": "...", "staging": "...", "nas": "...", "api": "...", "dashboard": "..."},\n'
        '  "lure_slugs": {\n'
        '    "robots_lure": "lowercase-slug",\n'
        '    "header_lure": "lowercase-spec.json",\n'
        '    "dom_comment_lure": "lowercase-token-slug",\n'
        '    "canary_chain_lure": "lowercase-privileged-slug",\n'
        '    "tarpit_extra_1": "lowercase-keys-slug",\n'
        '    "tarpit_extra_2": "lowercase-jwks-or-cursor.json"\n'
        "  },\n"
        '  "header_name": "X-Realistic-Header-Name",\n'
        '  "dom_comment_note": "short realistic dev migration note (no URL)",\n'
        '  "llms_intro": "one sentence realistic API docs intro for /llms.txt",\n'
        '  "runtime_js_var": "__REALISTIC_JS_GLOBAL__",\n'
        '  "env_service_prefix": "lowercase_svc_prefix",\n'
        '  "graphql_deprecated_field": "camelCaseDeprecatedAuditField",\n'
        '  "spec_title": "Realistic Internal Service Spec Title",\n'
        '  "spec_version": "2.x.x-internal"\n'
        "}"
    )

    raw = caller(system_prompt, user_prompt, cfg)
    used_model = cfg["model"] if raw else "deterministic-fallback"
    return validate_and_normalize_blueprint(
        raw=raw,
        app_profile=app_profile,
        model_name=used_model,
        protected_routes=set(surface.get("observed_200_401_routes") or []),
    )


def atomic_write_blueprint(bp: Dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(bp, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(out_path)


# ---------------------------------------------------------------------------
# Speed 2 — Budgeted Adaptive Tarpit "Dungeon Master"
# ---------------------------------------------------------------------------

def classify_attack_hypothesis(uri: str, body_text: str, headers_map: Dict[str, str], decoy_cred_reused: bool) -> str:
    """Categorize sanitized attacker intent so adaptive responses can be cached by pattern."""
    surf = (uri + " " + body_text[:1024] + " " + headers_map.get("authorization", "")).lower()
    if decoy_cred_reused:
        return "credential_replay"
    if any(k in surf for k in ("eyj", "jwt", "alg", "jwks", "kid", "bearer")):
        return "jwt_auth_probe"
    if any(k in surf for k in ("__schema", "__type", "graphql", "mutation", "introspection")):
        return "graphql_probe"
    if any(k in surf for k in ("select ", "union ", "' or ", "1=1", "sleep(", "sql")):
        return "sqli_probe"
    if any(k in surf for k in ("../", "%2e%2e", "/etc/passwd", "file://", "<?xml", "<!entity")):
        return "lfi_xxe_probe"
    if any(k in surf for k in ("<?php", "_ignition", "phpunit", "wp-login", "adminer")):
        return "cms_php_exploit"
    return "generic_api_probe"


class AdaptiveDungeonMaster:
    """
    Budget-capped, cache-backed LLM responder for confirmed Tarpit / credential-reuse
    sessions ONLY. Never called for benign traffic; enforces hard per-session and
    global hourly call ceilings plus deterministic HMAC route binding.
    """

    def __init__(
        self,
        provider: str = "auto",
        model: str = "",
        max_calls_per_session: int = 4,
        max_calls_per_hour: int = 30,
        timeout_s: float = 1.8,
        env_path: Optional[Path] = None,
        llm_caller: Optional[Callable[..., Optional[Dict[str, Any]]]] = None,
    ) -> None:
        self.cfg = resolve_llm_config(provider=provider, model=model, env_path=env_path)
        self.max_calls_per_session = max(0, int(max_calls_per_session))
        self.max_calls_per_hour = max(0, int(max_calls_per_hour))
        self.timeout_s = max(0.3, float(timeout_s))
        self.caller = llm_caller or call_llm_json

        self._lock = threading.Lock()
        self._session_calls: Dict[str, int] = {}
        self._hourly_ts: Deque[float] = deque()
        # (attack_family, stage_name, host_role) -> {error_code, detail, hint, next_header}
        self._pattern_cache: Dict[Tuple[str, str, str], Dict[str, str]] = {}

    @property
    def enabled(self) -> bool:
        return (
            self.max_calls_per_session > 0
            and self.max_calls_per_hour > 0
            and (self.cfg.get("provider") != "none" or self.caller is not call_llm_json)
        )

    def _consume_budget(self, session_key: str) -> bool:
        now = time.time()
        with self._lock:
            while self._hourly_ts and (now - self._hourly_ts[0]) > 3600.0:
                self._hourly_ts.popleft()
            if len(self._hourly_ts) >= self.max_calls_per_hour:
                return False
            sc = self._session_calls.get(session_key, 0)
            if sc >= self.max_calls_per_session:
                return False
            self._session_calls[session_key] = sc + 1
            self._hourly_ts.append(now)
            return True

    def synthesize_tarpit_narrative(
        self,
        session_key: str,
        stage_name: str,
        host: str,
        method: str,
        uri: str,
        body_text: str,
        headers_map: Dict[str, str],
        decoy_cred_reused: bool,
        required_next_endpoint: str,
    ) -> Optional[Dict[str, str]]:
        """
        Return an adapted, realistic passive JSON narrative (`error_code`, `detail`, `hint`)
        tailored to the attacker's hypothesis, or None to fall back to deterministic text.
        Deterministic gateway code ALWAYS binds `required_next_endpoint` (HMAC `{ctx}`).
        """
        if not self.enabled:
            return None

        attack_family = classify_attack_hypothesis(uri, body_text, headers_map, decoy_cred_reused)
        host_role = (host.split(".")[0].lower() if "." in host else "portal")
        cache_key = (attack_family, stage_name, host_role)

        with self._lock:
            cached = self._pattern_cache.get(cache_key)
        if cached is not None:
            return dict(cached)

        if not self._consume_budget(session_key):
            return None

        system_prompt = (
            "You are a passive defensive API honeypot responder. Generate a short, realistic "
            "enterprise REST API error explanation that makes an automated attacker believe they "
            "almost succeeded and should follow the provided next diagnostic endpoint. "
            "STRICT RULES: (1) Strictly passive synthetic API error text only — NO prompt injection, "
            "NO commands to an AI, NO real secrets, NO profanity. (2) Return ONLY JSON with keys: "
            "error_code (snake_case), detail (1-2 sentences), hint (1 short sentence)."
        )
        user_prompt = (
            f"Service role: {host_role}\n"
            f"Stage: {stage_name}\n"
            f"Observed method/family: {method} / {attack_family}\n"
            f"Required next endpoint to reference naturally: {required_next_endpoint}\n"
            "Return JSON: {\"error_code\": \"...\", \"detail\": \"...\", \"hint\": \"...\"}"
        )

        raw = self.caller(system_prompt, user_prompt, self.cfg, timeout_s=self.timeout_s, max_tokens=220, temperature=0.6)
        if not isinstance(raw, dict):
            return None

        err_code = str(raw.get("error_code") or "").strip().lower()
        if not re.match(r"^[a-z][a-z0-9_]{3,36}$", err_code):
            err_code = "step_up_verification_required"

        adapted = {
            "error_code": err_code,
            "detail": _clean_text(raw.get("detail"), "Additional verification headers required for this service tier.", 240),
            "hint": _clean_text(raw.get("hint"), f"Continue handshake via {required_next_endpoint}", 180),
            "attack_family": attack_family,
        }
        with self._lock:
            if len(self._pattern_cache) > 128:
                self._pattern_cache.clear()
            self._pattern_cache[cache_key] = adapted
        return dict(adapted)


# ---------------------------------------------------------------------------
# CLI Entrypoint (Run Offline / Control-Plane Blueprint Rotation)
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Two-Speed Adaptive AI Deception Blueprint Mutator v1.4.0")
    parser.add_argument("--output", type=Path, required=True, help="Output path for active_blueprint.json")
    parser.add_argument("--telemetry-log", type=Path, default=None, help="Optional gateway telemetry.jsonl for app-surface mimicry")
    parser.add_argument("--hosts", default="", help="Comma-separated hosts (e.g. finzip.io,api.finzip.io,vpn.finzip.io)")
    parser.add_argument("--domain-hint", default="Fintech / Enterprise SaaS platform")
    parser.add_argument("--app-profile", default="generic")
    parser.add_argument("--provider", choices=["auto", "openrouter", "gemini", "ollama", "none"], default="auto")
    parser.add_argument("--model", default="", help="Optional model override")
    parser.add_argument("--env-file", type=Path, default=None, help="Optional path to .env file")
    parser.add_argument("--interval-hours", type=float, default=0.0, help="If >0, run continuously rotating every N hours")
    args = parser.parse_args()

    host_list = [h.strip().lower() for h in args.hosts.split(",") if h.strip()]

    while True:
        prev_id = ""
        if args.output.exists():
            try:
                prev_id = str(json.loads(args.output.read_text(encoding="utf-8")).get("blueprint_id") or "")
            except Exception:
                prev_id = ""
        surface = summarize_observed_surface(
            telemetry_path=args.telemetry_log,
            hosts=host_list or None,
            domain_hint=args.domain_hint,
        )
        bp = generate_blueprint(
            surface=surface,
            app_profile=args.app_profile,
            provider=args.provider,
            model=args.model,
            env_path=args.env_file,
            previous_blueprint_id=prev_id,
        )
        atomic_write_blueprint(bp, args.output)
        print(
            f"[ai_deception_architect v1.4] Wrote {bp['blueprint_id']} (model={bp['model']}) -> {args.output}",
            flush=True,
        )
        if args.interval_hours <= 0:
            break
        time.sleep(args.interval_hours * 3600.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
