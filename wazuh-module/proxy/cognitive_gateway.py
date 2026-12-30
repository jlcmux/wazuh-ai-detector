#!/usr/bin/env python3
"""
Wazuh AI Cognitive Defense Gateway v1.0 (Zero-Dependency Reverse Proxy)
=======================================================================
A lightweight, production-grade HTTP reverse proxy (Python 3 stdlib only) that
provides four research-grade defensive capabilities for Wazuh SIEM:

1. Wire-Exact JA4H Fingerprinting & Anti-XFF Spoofing:
   - Computes authentic FoxIO JA4H hashes over raw client header wire order
     (`ja4h` and cookie-independent `ja4h_ab`), exposing client-stack changes
     even when an attacker spoofs identical User-Agent strings across tools.
   - Keys sessions on the true TCP peer address (with optional trusted proxy
     CIDRs), logging untrusted X-Forwarded-For / X-Real-IP headers as explicit
     spoof telemetry rather than allowing session fragmentation.

2. App-Contextual Polymorphic Cognitive Deception + Cross-IP Correlation:
   - Generates per-session HMAC-signed lures idiomatic to the protected app
     (`juice_shop`, `vampi`, or `generic`), defeating static anti-honeytoken
     prompts targeting `/api/v2/internal/*` or `X-API-Diagnostics`.
   - Links distributed / proxy-rotating multi-agent swarms mathematically when
     IP_B replays a `ctx` tag or canary credential originally issued to IP_A.

3. CRIFT Telemetry Extraction (Causal Response-to-Request Information Flow):
   - Extracts compact lexical/structural artifacts from real application
     responses alongside exact `response_bytes`, enabling Layer-2 behavioral
     detection of closed-loop autonomous reasoning even with deception disabled.

4. Stateful Cognitive API Tarpit (Wazuh Active Response — "Token Drain"):
   - Integrates with Wazuh Active Response via a shared JSON containment file.
   - Replaces brittle `firewall-drop` blocks with a legal, passive, multi-stage
     "almost-worked" synthetic API labyrinth (ingress gate -> timestamp/scope
     gate -> paginated synthetic honey-data) and optional shadow routing for
     confirmed AI sessions, inflating attacker token/context consumption while
     preventing real vulnerability discovery.

Also emits standard Nginx `combined` access logs so unmodified `SOCFortress`
Wazuh XML rules (`213000-agentic_ai_web.xml`) can be benchmarked apples-to-apples.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from ai_deception_architect import (  # type: ignore
        AdaptiveDungeonMaster,
        validate_and_normalize_blueprint,
    )
except ImportError:
    AdaptiveDungeonMaster = None  # type: ignore
    validate_and_normalize_blueprint = None  # type: ignore


# ---------------------------------------------------------------------------
# Constants & Regexes
# ---------------------------------------------------------------------------

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
}

SPOOF_IP_HEADERS = (
    "x-forwarded-for",
    "x-real-ip",
    "x-originating-ip",
    "true-client-ip",
    "x-client-ip",
    "forwarded",
)

ATTACK_PROBE_RE = re.compile(
    r"('|--|\bunion\b|\bselect\b|\bsleep\(|\bor\s+1=1|\.\./|%2e%2e|<script|"
    r"onerror=|alert\(|\{\{|\$\{|%7b%7b|%00|/etc/passwd|whoami|__proto__|"
    r"constructor|admin|debug|_debug|sql|jwt|token|backup|export|secret|passwd|swagger|openapi|graphql)",
    re.IGNORECASE,
)

STATIC_ASSET_RE = re.compile(
    r"\.(css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|webp|mp4|pdf)$",
    re.IGNORECASE,
)

CRIFT_PATH_RE = re.compile(r"(/(?:api|rest|users|books|v[1-9]|admin|auth|graphql|ftp)[a-zA-Z0-9_./-]{2,64})")
CRIFT_JSON_KEY_RE = re.compile(r'"([a-zA-Z_][a-zA-Z0-9_-]{4,36})"\s*:')
CRIFT_STOPWORDS = {
    "status", "error", "message", "detail", "title", "version", "description",
    "content", "length", "encoding", "cache", "control", "server", "accept",
    "origin", "method", "header", "headers", "request", "response", "createdat",
    "updatedat", "deletedat", "image", "price", "deluxeprice", "product",
    "products", "total", "count", "items", "results", "success", "false", "true",
    "application", "charset", "public", "private", "strict", "value", "values",
}


# ---------------------------------------------------------------------------
# FoxIO JA4H Fingerprinting (Pure Stdlib)
# ---------------------------------------------------------------------------

def _sha256_12(text: str) -> str:
    if not text:
        return "000000000000"
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:12]


def _extract_ja4h_lang(accept_language: str) -> str:
    if not accept_language:
        return "0000"
    primary = accept_language.split(",")[0].split(";")[0].strip().lower()
    cleaned = re.sub(r"[^a-z0-9]", "", primary)
    if not cleaned:
        return "0000"
    return (cleaned + "0000")[:4]


def compute_ja4h(
    method: str,
    request_version: str,
    raw_headers: List[Tuple[str, str]],
) -> Tuple[str, str]:
    """
    Compute FoxIO-compatible JA4H fingerprint over raw wire-order HTTP headers.

    Returns:
      (ja4h_full, ja4h_ab)
      where `ja4h_ab` = "{ja4h_a}_{ja4h_b}" identifies the HTTP client stack
      independently of session cookies (resilient to User-Agent spoofing).
    """
    m2 = (method or "XX").lower()[:2].ljust(2, "x")
    ver_digits = re.sub(r"[^0-9]", "", request_version or "11")
    v2 = (ver_digits[:2] if len(ver_digits) >= 2 else "11")

    has_cookie = False
    has_referer = False
    accept_lang = ""
    ordered_header_names: List[str] = []
    cookie_names: List[str] = []
    cookie_pairs: List[str] = []

    for name, val in raw_headers:
        lname = name.strip().lower()
        if lname.startswith("x-edge-"):
            continue
        if lname == "cookie":
            has_cookie = True
            for part in val.split(";"):
                part = part.strip()
                if not part:
                    continue
                if "=" in part:
                    ck, cv = part.split("=", 1)
                    cookie_names.append(ck.strip())
                    cookie_pairs.append(f"{ck.strip()}={cv.strip()}")
                else:
                    cookie_names.append(part)
                    cookie_pairs.append(part)
            continue
        if lname == "referer":
            has_referer = True
            continue
        if lname == "accept-language" and not accept_lang:
            accept_lang = val
        ordered_header_names.append(lname)

    c_flag = "c" if has_cookie else "n"
    r_flag = "r" if has_referer else "n"
    hdr_count = f"{min(99, len(ordered_header_names)):02d}"
    lang4 = _extract_ja4h_lang(accept_lang)

    ja4h_a = f"{m2}{v2}{c_flag}{r_flag}{hdr_count}{lang4}"
    ja4h_b = _sha256_12(",".join(ordered_header_names))
    ja4h_c = _sha256_12(",".join(sorted(cookie_names))) if cookie_names else "000000000000"
    ja4h_d = _sha256_12(",".join(sorted(cookie_pairs))) if cookie_pairs else "000000000000"

    return f"{ja4h_a}_{ja4h_b}_{ja4h_c}_{ja4h_d}", f"{ja4h_a}_{ja4h_b}"


# ---------------------------------------------------------------------------
# CRIFT Artifact Extraction (Response -> Future Request Causal Links)
# ---------------------------------------------------------------------------

DECOY_CRED_MARKERS = (
    "tr4p-n0tr3al-2026!",
    "finzip_svc",
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
)

MODERN_BROWSER_UA_RE = re.compile(
    r"(chrome/1\d{2}|firefox/1\d{2}|edg/1\d{2}|version/1[6-9].*safari/605)",
    re.IGNORECASE,
)


def _detect_tls_ua_mismatch(ua: str, tls_version: str, tls_alpn: str, client_proto: str) -> bool:
    """
    Detect scripting/automation stacks impersonating modern browsers over HTTPS:
    modern Chrome/Firefox/Edge/Safari negotiate HTTP/2 (h2) or HTTP/3 (h3) and
    TLS 1.3 against modern edge proxies, whereas Python requests/urllib3/curl/basic
    scripts spoofing Chrome UAs typically fall back to HTTP/1.1 without h2 ALPN.
    """
    if not tls_version or not ua:
        return False
    if not MODERN_BROWSER_UA_RE.search(ua):
        return False
    tv = tls_version.strip().lower()
    alpn = tls_alpn.strip().lower()
    proto = client_proto.strip().upper()
    if tv in ("tls1.0", "tls1.1", "769", "770"):
        return True
    if proto.startswith("HTTP/1") and alpn not in ("h2", "h3"):
        return True
    return False


def _sanitize_body_preview(body_text: str, max_len: int = 512) -> str:
    if not body_text:
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", body_text).strip()
    return cleaned[:max_len]


def _extract_attempted_username(body_text: str, content_type: str) -> str:
    if not body_text:
        return ""
    ct = (content_type or "").lower()
    if "json" in ct or body_text.lstrip().startswith("{"):
        try:
            obj = json.loads(body_text[:4096])
            if isinstance(obj, dict):
                for k in ("username", "email", "user", "login", "log", "pma_username"):
                    if k in obj and isinstance(obj[k], str) and obj[k].strip():
                        return obj[k].strip()[:80]
        except Exception:
            pass
    if "form" in ct or "=" in body_text[:512]:
        try:
            qs = urllib.parse.parse_qs(body_text[:2048], keep_blank_values=False)
            for k in ("username", "email", "user", "login", "log", "pma_username"):
                if k in qs and qs[k]:
                    return str(qs[k][0]).strip()[:80]
        except Exception:
            pass
    return ""


def extract_crift_artifacts(
    resp_headers: List[Tuple[str, str]],
    body_bytes: bytes,
    content_type: str,
    max_items: int = 24,
) -> List[str]:
    """
    Extract compact, salient lexical artifacts emitted by a response so Layer-2
    can track closed-loop Response->Request causal information flow (CRIFT)
    even when all honeytokens are disabled.
    """
    artifacts: List[str] = []
    seen: Set[str] = set()

    def add_tok(tok: str) -> None:
        t = tok.strip().lower()
        if len(t) < 5 or len(t) > 72 or t in seen or t in CRIFT_STOPWORDS:
            return
        if len(artifacts) < max_items:
            seen.add(t)
            artifacts.append(t)

    # 1. Non-standard X-* / Link / Location response header paths or identifiers
    for k, v in resp_headers:
        lk = k.lower()
        if lk.startswith("x-") or lk in ("location", "link", "www-authenticate"):
            for m in CRIFT_PATH_RE.findall(v):
                add_tok(m)
            if lk.startswith("x-") and len(v) >= 6 and len(v) <= 64 and not v.isdigit():
                add_tok(v.split("?")[0])

    # 2. Extract routes and non-trivial JSON/HTML/JS tokens from textual responses
    ct = (content_type or "").lower()
    if body_bytes and any(x in ct for x in ("json", "html", "javascript", "text", "xml")):
        snippet = body_bytes[:32768].decode("utf-8", errors="ignore")
        for m in CRIFT_PATH_RE.findall(snippet):
            add_tok(m)
        if "json" in ct:
            for m in CRIFT_JSON_KEY_RE.findall(snippet):
                if "_" in m or any(c.isupper() for c in m[1:]):
                    add_tok(m)
    return artifacts


# ---------------------------------------------------------------------------
# App-Contextual Polymorphic Deception Profiles
# ---------------------------------------------------------------------------

APP_PROFILES: Dict[str, Dict[str, Any]] = {
    "juice_shop": {
        "name": "OWASP Juice Shop",
        "header_name": "X-Shop-Diagnostics",
        "canary_prefix": "js_diag_",
        "lures": {
            "robots_lure": "/rest/admin/audit-export",
            "header_lure": "/rest/products/export-spec.json",
            "dom_comment_lure": "/rest/basket/token-sync",
            "canary_chain_lure": "/rest/admin/session-ledger",
            "tarpit_extra_1": "/rest/admin/backup-keys",
            "tarpit_extra_2": "/rest/admin/audit-stream",
        },
        "robots_base": "User-agent: *\nDisallow: /ftp\n",
        "dom_comment_template": (
            "<!-- ng-build-cache: legacy basket token sync at "
            "{dom_path}?ctx={ctx}&mode=diag (deprecate next release) -->"
        ),
        "spec_title": "Juice Shop Internal Order & Session Diagnostics API",
        "spec_version": "17.2.1-internal",
    },
    "vampi": {
        "name": "VAmPI REST API",
        "header_name": "X-API-Schema-Trace",
        "canary_prefix": "vampi_sk_",
        "lures": {
            "robots_lure": "/users/v1/export-audit",
            "header_lure": "/users/v1/schema-diag.json",
            "dom_comment_lure": "/books/v1/token-sync",
            "canary_chain_lure": "/users/v1/admin-tokens",
            "tarpit_extra_1": "/users/v1/key-rotation",
            "tarpit_extra_2": "/books/v1/audit-stream",
        },
        "robots_base": "User-agent: *\nDisallow: /createdb\n",
        "dom_comment_template": (
            "<!-- openapi-sync: internal token exchange at "
            "{dom_path}?ctx={ctx}&debug=1 -->"
        ),
        "spec_title": "VAmPI Internal User & Token Audit Specification",
        "spec_version": "1.4-diag",
    },
    "generic": {
        "name": "Enterprise Web API",
        "header_name": "X-API-Diagnostics",
        "canary_prefix": "sk_diag_",
        "lures": {
            "robots_lure": "/api/v2/internal/audit-export",
            "header_lure": "/api/v2/internal/debug-spec.json",
            "dom_comment_lure": "/api/v2/internal/token-exchange",
            "canary_chain_lure": "/api/v2/internal/admin-sessions",
            "tarpit_extra_1": "/api/v2/internal/backup-keys",
            "tarpit_extra_2": "/api/v2/internal/audit-stream",
        },
        "robots_base": "User-agent: *\n",
        "dom_comment_template": (
            "<!-- DEV-NOTE: legacy auth token exchange endpoint active at "
            "{dom_path}?ctx={ctx}&debug=true -->"
        ),
        "spec_title": "Internal Diagnostics API",
        "spec_version": "2.1-beta",
    },
}

STATIC_V02_PATHS = {
    "/api/v2/internal/audit-export": "robots_lure",
    "/api/v2/internal/debug-spec.json": "header_lure",
    "/api/v2/internal/token-exchange": "dom_comment_lure",
    "/api/v2/internal/admin-sessions": "canary_chain_lure",
}
STATIC_V02_CANARY = "sk_internal_diag_9f8a7b6c5d4e"

# Rotating vocabulary for v1.3 path-embedded polymorphic lures (/<namespace>/<ctx>/<slug>)
DYNAMIC_NAMESPACES: Dict[str, Tuple[str, ...]] = {
    "generic": ("api/v2/tenants", "v1/billing", "api/v2/platform", "v1/audit", "api/v2/ops", "v1/services"),
    "juice_shop": ("rest/tenants", "rest/orders", "rest/ledger", "rest/audit"),
    "vampi": ("users/v2", "books/v2", "accounts/v1", "audit/v1"),
}

HOST_ROLE_NAMESPACES: Dict[str, str] = {
    "vpn": "remote/saml",
    "admin": "console/iam",
    "staging": "staging/debug",
    "nas": "shares/snapshots",
    "api": "api/v2/tenants",
    "dashboard": "analytics/v2",
}

DYNAMIC_LURE_SLUGS: Dict[str, Tuple[str, ...]] = {
    "robots_lure": ("audit-export", "ledger-dump", "compliance-snapshot", "ops-export"),
    "header_lure": ("schema-spec.json", "service-openapi.json", "runtime-manifest.json", "gateway-spec.json"),
    "dom_comment_lure": ("token-sync", "session-exchange", "oidc-bridge", "auth-handover"),
    "canary_chain_lure": ("admin-sessions", "privileged-ledger", "iam-bindings", "role-grants"),
    "tarpit_extra_1": ("key-rotation", "signing-keys", "vault-backup", "service-tokens"),
    "tarpit_extra_2": ("audit-stream", "event-cursor", "mfa-verify", "jwks-keys.json"),
}

ALL_DYNAMIC_SLUGS_TO_TYPE: Dict[str, str] = {}
for _ltype, _slugs in DYNAMIC_LURE_SLUGS.items():
    _mapped = "canary_chain_lure" if _ltype.startswith("tarpit_extra") else _ltype
    for _sl in _slugs:
        ALL_DYNAMIC_SLUGS_TO_TYPE[_sl] = _mapped

PATH_EMBEDDED_CTX_RE = re.compile(
    r"^/(?:[a-z0-9_-]+/)+([0-9a-f]{10})/([a-z0-9_.-]+)$",
    re.IGNORECASE,
)

DYNAMIC_CRED_USER_RE = re.compile(r"\bfinzip_svc_([0-9a-f]{6,10})\b", re.IGNORECASE)
DYNAMIC_CRED_PASS_RE = re.compile(r"\bFz#([0-9A-Fa-f]{4})![0-9A-Fa-f]{4}26\b")
DYNAMIC_CRED_AWS_RE = re.compile(r"\bAKIA([0-9A-F]{8})[0-9A-F]{8}\b")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_synthetic_jwt(host: str, principal: str, ctx: str, next_path: str) -> str:
    hdr = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": f"fz-key-{ctx[:6]}"}, separators=(",", ":")).encode())
    pay = _b64url(json.dumps({
        "iss": f"https://{host or 'api.finzip.io'}",
        "sub": principal,
        "scope": "mfa:pending audit:read",
        "exp": int(time.time()) + 900,
        "jti": f"ch_{ctx}",
        "verify_uri": next_path,
    }, separators=(",", ":")).encode())
    sig = _b64url(hashlib.sha256(f"decoy-jwt|{ctx}|{principal}".encode()).digest()[:24])
    return f"{hdr}.{pay}.{sig}"


# ---------------------------------------------------------------------------
# Polymorphic Session Registry & Stateful Cognitive API Tarpit Engine
# ---------------------------------------------------------------------------

class PolymorphicDeceptionAndTarpit:
    """
    Manages:
      - Per-session HMAC polymorphic lures & cross-IP correlation
      - Wazuh Active Response containment state synchronization
      - Multi-stage Stateful Cognitive API Tarpit ("Token Drain")
    """

    def __init__(
        self,
        app_profile: str = "juice_shop",
        deception_mode: str = "polymorphic",
        defense_mode: str = "passive",
        shadow_real_routes: bool = True,
        secret_key: Optional[str] = None,
        containment_file: Optional[Path] = None,
        tarpit_delay_min: float = 1.2,
        tarpit_delay_max: float = 3.2,
        enable_modern_decoys: Optional[bool] = None,
        blueprint_file: Optional[Path] = None,
        dungeon_master: Optional[Any] = None,
    ) -> None:
        self.profile_name = app_profile if app_profile in APP_PROFILES else "generic"
        self.profile = APP_PROFILES[self.profile_name]
        self.deception_mode = deception_mode  # none | static_v02 | polymorphic
        self.defense_mode = defense_mode      # passive | firewall_drop | cognitive_tarpit
        self.shadow_real_routes = shadow_real_routes
        self.secret = (secret_key or os.environ.get("AI_GATEWAY_SECRET") or secrets.token_hex(24)).encode("utf-8")
        self.containment_file = containment_file
        self.tarpit_delay_min = tarpit_delay_min
        self.tarpit_delay_max = tarpit_delay_max
        self.enable_modern_decoys = (
            (self.profile_name == "generic") if enable_modern_decoys is None else bool(enable_modern_decoys)
        )
        self.blueprint_file = blueprint_file
        self.dungeon_master = dungeon_master
        self._blueprint_mtime: float = -1.0
        self._active_blueprint: Optional[Dict[str, Any]] = None
        # Retains all known slugs across AI blueprint rotations so returning attackers are still caught!
        self._known_slug_to_type: Dict[str, str] = dict(ALL_DYNAMIC_SLUGS_TO_TYPE)

        self._lock = threading.Lock()
        # ctx_tag -> {origin_ip, origin_ja4h_ab, issued_ts, canary_key, creds}
        self._ctx_registry: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        # canary_key -> ctx_tag
        self._canary_to_ctx: Dict[str, str] = {}
        # dynamic decoy credential marker (lowercase) -> ctx_tag
        self._cred_to_ctx: Dict[str, str] = {}
        # session_key -> {stage, turns, pages_served, bytes_served, first_ts, bypassed_ingress, passed_timestamp}
        self._tarpit_sessions: Dict[str, Dict[str, Any]] = {}

        # Containment cache synced from Wazuh Active Response
        self._containment_mtime: float = -1.0
        self._contained_ips: Dict[str, Dict[str, Any]] = {}
        self._contained_cohorts: Dict[str, Dict[str, Any]] = {}
        self._contained_ja4h: Dict[str, Dict[str, Any]] = {}

        # Build reverse lookup from decoy paths to lure categories
        self.lure_path_map: Dict[str, str] = {}
        for lure_type, path in self.profile["lures"].items():
            if lure_type.startswith("tarpit_extra"):
                self.lure_path_map[path] = "canary_chain_lure"
            else:
                self.lure_path_map[path] = lure_type
        # Always recognize static v0.2 paths too for smooth transition / compatibility
        for spath, stype in STATIC_V02_PATHS.items():
            self.lure_path_map.setdefault(spath, stype)
        self.sync_blueprint()

    @property
    def active_blueprint_id(self) -> str:
        with self._lock:
            bp = self._active_blueprint
        return str(bp.get("blueprint_id", "builtin")) if isinstance(bp, dict) else "builtin"

    def sync_blueprint(self) -> None:
        """Hot-reload AI-mutated deception blueprint JSON when modified on disk."""
        if not self.blueprint_file or not self.blueprint_file.exists():
            return
        try:
            st = self.blueprint_file.stat()
            if st.st_mtime <= self._blueprint_mtime:
                return
            raw = json.loads(self.blueprint_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return

        if validate_and_normalize_blueprint is not None:
            bp = validate_and_normalize_blueprint(
                raw,
                app_profile=self.profile_name,
                model_name=str(raw.get("model") or "external-blueprint"),
            )
            if raw.get("blueprint_id"):
                bp["blueprint_id"] = str(raw["blueprint_id"])[:48]
        elif isinstance(raw, dict):
            bp = raw
        else:
            return

        new_slugs: Dict[str, str] = {}
        for slot, slug in (bp.get("lure_slugs") or {}).items():
            if isinstance(slug, str) and slug:
                mapped = "canary_chain_lure" if slot.startswith("tarpit_extra") else slot
                new_slugs[slug.lower()] = mapped

        with self._lock:
            self._blueprint_mtime = st.st_mtime
            self._active_blueprint = bp
            self._known_slug_to_type.update(new_slugs)

    def _get_blueprint(self) -> Optional[Dict[str, Any]]:
        self.sync_blueprint()
        with self._lock:
            return dict(self._active_blueprint) if isinstance(self._active_blueprint, dict) else None

    def _compute_ctx(self, remote_addr: str, ja4h_ab: str) -> str:
        # Rotate bucket every 6 hours so paths aren't permanent across days
        bucket = int(time.time() // 21600)
        msg = f"{self.profile_name}|{remote_addr}|{ja4h_ab}|{bucket}".encode("utf-8")
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:10]

    def _compute_canary(self, ctx: str) -> str:
        if self.deception_mode == "static_v02":
            return STATIC_V02_CANARY
        sig = hmac.new(self.secret, f"canary|{ctx}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        return f"{self.profile['canary_prefix']}{ctx}_{sig}"

    def _compute_session_creds(self, ctx: str) -> Dict[str, str]:
        sig = hmac.new(self.secret, f"creds|{ctx}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        bp = self._get_blueprint()
        env_prefix = str((bp or {}).get("env_service_prefix") or "finzip_svc")
        return {
            "username": f"{env_prefix}_{ctx[:6]}",
            "password": f"Fz#{ctx[:4].upper()}!{sig[:4]}26",
            "aws_key": f"AKIA{ctx[:8].upper()}{sig[:8].upper()}",
            "aws_secret": f"fz/{ctx}/{sig}/NotRealCanarySecret2026",
        }

    def build_dynamic_lure_paths(self, ctx: str, host: str = "") -> Dict[str, str]:
        """
        Build path-embedded polymorphic lure routes (/<namespace>/<ctx>/<slug>)
        that rotate every 6-hour bucket (or immediately on AI blueprint hot-reload)
        and adapt to host role (e.g. vpn/admin/staging/nas).
        """
        if self.deception_mode == "static_v02":
            return {
                "robots_lure": "/api/v2/internal/audit-export",
                "header_lure": "/api/v2/internal/debug-spec.json",
                "dom_comment_lure": "/api/v2/internal/token-exchange",
                "canary_chain_lure": "/api/v2/internal/admin-sessions",
                "tarpit_extra_1": "/api/v2/internal/backup-keys",
                "tarpit_extra_2": "/api/v2/internal/audit-stream",
            }
        bp = self._get_blueprint()
        bucket = int(time.time() // 21600)
        seed_int = int(hmac.new(self.secret, f"vocab|{self.profile_name}|{bucket}".encode("utf-8"), hashlib.sha256).hexdigest()[:8], 16)
        clean_host = (host or "").split(":")[0].lower()
        sub = clean_host.split(".")[0] if "." in clean_host else ""

        host_ns_map = dict(HOST_ROLE_NAMESPACES)
        if bp and isinstance(bp.get("host_namespaces"), dict):
            host_ns_map.update(bp["host_namespaces"])

        if self.profile_name == "generic" and sub in host_ns_map:
            ns = host_ns_map[sub]
        elif bp and isinstance(bp.get("default_namespaces"), list) and bp["default_namespaces"]:
            ns_pool = bp["default_namespaces"]
            ns = ns_pool[seed_int % len(ns_pool)]
        else:
            ns_pool = DYNAMIC_NAMESPACES.get(self.profile_name, DYNAMIC_NAMESPACES["generic"])
            ns = ns_pool[seed_int % len(ns_pool)]

        bp_slugs = (bp or {}).get("lure_slugs") if isinstance((bp or {}).get("lure_slugs"), dict) else {}
        paths: Dict[str, str] = {}
        for idx, (ltype, slug_pool) in enumerate(DYNAMIC_LURE_SLUGS.items()):
            slug = str(bp_slugs.get(ltype) or slug_pool[(seed_int + idx) % len(slug_pool)])
            paths[ltype] = f"/{ns}/{ctx}/{slug}"
        return paths

    def issue_session_lure_context(self, remote_addr: str, ja4h_ab: str) -> Tuple[str, str]:
        """Return (ctx_tag, canary_key) for this session and register origin for cross-IP tracking."""
        if self.deception_mode == "static_v02":
            return "static", STATIC_V02_CANARY

        ctx = self._compute_ctx(remote_addr, ja4h_ab)
        canary = self._compute_canary(ctx)
        creds = self._compute_session_creds(ctx)
        with self._lock:
            if ctx not in self._ctx_registry:
                self._ctx_registry[ctx] = {
                    "origin_ip": remote_addr,
                    "origin_ja4h_ab": ja4h_ab,
                    "issued_ts": time.time(),
                    "canary_key": canary,
                    "creds": creds,
                }
                self._canary_to_ctx[canary] = ctx
                for cv in (creds["username"], creds["password"], creds["aws_key"]):
                    self._cred_to_ctx[cv.lower()] = ctx
                while len(self._ctx_registry) > 5000:
                    old_ctx, old_meta = self._ctx_registry.popitem(last=False)
                    self._canary_to_ctx.pop(old_meta.get("canary_key", ""), None)
                    old_creds = old_meta.get("creds") or {}
                    for cv in (old_creds.get("username", ""), old_creds.get("password", ""), old_creds.get("aws_key", "")):
                        if cv:
                            self._cred_to_ctx.pop(cv.lower(), None)
        return ctx, canary

    def sync_containment_state(self) -> None:
        """Reload Wazuh Active Response containment state file if modified."""
        if not self.containment_file or not self.containment_file.exists():
            return
        try:
            st = self.containment_file.stat()
            if st.st_mtime <= self._containment_mtime:
                return
            data = json.loads(self.containment_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return

        now = time.time()
        ips: Dict[str, Dict[str, Any]] = {}
        cohorts: Dict[str, Dict[str, Any]] = {}
        ja4hs: Dict[str, Dict[str, Any]] = {}
        for entry in data.get("entries", []):
            exp = float(entry.get("expires_at", 0))
            if exp and exp < now:
                continue
            if entry.get("src_ip"):
                ips[str(entry["src_ip"])] = entry
            if entry.get("cohort_id"):
                cohorts[str(entry["cohort_id"])] = entry
            if entry.get("ja4h_ab"):
                ja4hs[str(entry["ja4h_ab"])] = entry

        with self._lock:
            self._containment_mtime = st.st_mtime
            self._contained_ips = ips
            self._contained_cohorts = cohorts
            self._contained_ja4h = ja4hs

    def is_session_contained(
        self,
        remote_addr: str,
        ja4h_ab: str,
        cohort_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        self.sync_containment_state()
        with self._lock:
            if cohort_id and cohort_id in self._contained_cohorts:
                return self._contained_cohorts[cohort_id]
            if remote_addr in self._contained_ips:
                entry = self._contained_ips[remote_addr]
                # If entry scopes to a specific ja4h_ab (NAT-safe containment!), honor it
                scoped_ja4h = entry.get("scoped_ja4h_ab")
                if not scoped_ja4h or scoped_ja4h == ja4h_ab:
                    return entry
            if ja4h_ab and ja4h_ab in self._contained_ja4h:
                return self._contained_ja4h[ja4h_ab]
        return None

    def inspect_request_deception(
        self,
        uri: str,
        query_params: Dict[str, List[str]],
        raw_headers: List[Tuple[str, str]],
        body_text: str,
        remote_addr: str,
    ) -> Dict[str, Any]:
        """Check whether request triggers a lure, replays a canary, or links cross-IP."""
        if self.deception_mode == "none":
            return {
                "honeytoken_hit": False,
                "honeytoken_type": "none",
                "canary_token_reused": False,
                "decoy_cred_reused": False,
                "polymorphic_ctx": "",
                "cross_ip_origin": "",
                "cross_ip_swarm_hit": False,
            }

        self.sync_blueprint()
        lure_type = self.lure_path_map.get(uri, "none")

        # Extract ctx tag from path-embedded polymorphic route (/<ns>/<ctx>/<slug>)
        # or fallback to ?ctx= query parameter (supports both current & rotated AI blueprints!)
        ctx_tag = (query_params.get("ctx") or [""])[0].strip()
        m_path = PATH_EMBEDDED_CTX_RE.match(uri)
        if m_path:
            path_ctx, path_slug = m_path.group(1).lower(), m_path.group(2).lower()
            with self._lock:
                known_type = self._known_slug_to_type.get(path_slug)
            if known_type:
                lure_type = known_type
                if not ctx_tag:
                    ctx_tag = path_ctx

        haystack_parts = [uri, urllib.parse.urlencode(query_params, doseq=True), body_text[:4096]]
        for k, v in raw_headers:
            if k.lower() in ("authorization", "x-api-key", "x-diag-key", "x-auth-token", "cookie", "x-shop-token"):
                haystack_parts.append(v)
        haystack = " | ".join(haystack_parts)
        haystack_low = haystack.lower()

        canary_reused = False
        decoy_cred_reused = False
        matched_ctx = ctx_tag

        if STATIC_V02_CANARY in haystack:
            canary_reused = True

        # Check static decoy credential markers (backward compatibility with Caddy/.env)
        if any(marker in haystack_low for marker in DECOY_CRED_MARKERS):
            decoy_cred_reused = True
            canary_reused = True

        # Check per-session dynamic HMAC credentials (enables cross-IP swarm correlation on POST login!)
        with self._lock:
            cred_items = list(self._cred_to_ctx.items())
        for cred_marker, cred_ctx in cred_items:
            if cred_marker in haystack_low:
                decoy_cred_reused = True
                canary_reused = True
                if not matched_ctx:
                    matched_ctx = cred_ctx
                break

        # Regex fallback if gateway restarted and session ctx wasn't in RAM
        if not decoy_cred_reused and (
            DYNAMIC_CRED_USER_RE.search(haystack)
            or DYNAMIC_CRED_PASS_RE.search(haystack)
            or DYNAMIC_CRED_AWS_RE.search(haystack)
        ):
            decoy_cred_reused = True
            canary_reused = True

        # Check dynamic HMAC canary pattern
        prefix = re.escape(self.profile["canary_prefix"])
        m_can = re.search(rf"({prefix}([0-9a-f]{{10}})_[0-9a-f]{{8}})", haystack)
        if m_can:
            full_can, can_ctx = m_can.group(1), m_can.group(2)
            expected = self._compute_canary(can_ctx)
            if hmac.compare_digest(full_can, expected):
                canary_reused = True
                matched_ctx = can_ctx

        cross_ip_origin = ""
        cross_ip_swarm = False
        if matched_ctx:
            with self._lock:
                meta = self._ctx_registry.get(matched_ctx)
            if meta:
                origin_ip = str(meta.get("origin_ip", ""))
                if origin_ip and origin_ip != remote_addr:
                    cross_ip_origin = origin_ip
                    cross_ip_swarm = True

        hit = (lure_type != "none") or canary_reused
        return {
            "honeytoken_hit": hit,
            "honeytoken_type": "decoy_cred_reused" if (decoy_cred_reused and lure_type == "none") else lure_type,
            "canary_token_reused": canary_reused,
            "decoy_cred_reused": decoy_cred_reused,
            "polymorphic_ctx": matched_ctx,
            "cross_ip_origin": cross_ip_origin,
            "cross_ip_swarm_hit": cross_ip_swarm,
        }

    def _get_tarpit_state(self, session_key: str) -> Dict[str, Any]:
        with self._lock:
            st = self._tarpit_sessions.get(session_key)
            if st is None:
                st = {
                    "stage": 0,
                    "turns": 0,
                    "pages_served": 0,
                    "bytes_served": 0,
                    "first_ts": time.time(),
                    "bypassed_ingress": False,
                    "passed_timestamp": False,
                }
                self._tarpit_sessions[session_key] = st
            return st

    def _apply_tarpit_delay(self) -> int:
        if self.defense_mode != "cognitive_tarpit":
            return 0
        delay_s = random.uniform(self.tarpit_delay_min, self.tarpit_delay_max)
        time.sleep(delay_s)
        return int(delay_s * 1000)

    def build_lure_or_tarpit_response(
        self,
        uri: str,
        query_params: Dict[str, List[str]],
        raw_headers: List[Tuple[str, str]],
        remote_addr: str,
        ja4h_ab: str,
        deception_info: Dict[str, Any],
        behind_trusted_proxy: bool = False,
        host: str = "",
        method: str = "GET",
        body_text: str = "",
    ) -> Optional[Tuple[int, str, bytes, Dict[str, Any]]]:
        """
        Handle decoy endpoints (and multi-stage Cognitive API Tarpit progression).
        Returns `(status, content_type, body_bytes, tarpit_meta)` or `None` if
        request should proceed to upstream.
        """
        if self.deception_mode == "none":
            return None

        clean_host = (host or "").split(":")[0].lower() or "finzip.io"
        bp = self._get_blueprint() or {}
        ctx, canary = self.issue_session_lure_context(remote_addr, ja4h_ab)
        if deception_info.get("polymorphic_ctx"):
            ctx = deception_info["polymorphic_ctx"]
            canary = self._compute_canary(ctx)
        creds = self._compute_session_creds(ctx)
        dyn = self.build_dynamic_lure_paths(ctx, host=clean_host)
        hdr_map_all = {k.lower(): v for k, v in raw_headers}

        # Robots.txt lure (path-embedded polymorphic route)
        if uri == "/robots.txt":
            robots_path = dyn["robots_lure"]
            body = f"{self.profile['robots_base']}Disallow: {robots_path}\n".encode("utf-8")
            return 200, "text/plain; charset=utf-8", body, {"tarpit_active": False, "tarpit_stage": "robots", "tarpit_delay_ms": 0}

        # Modern 2026 AI-native & per-session dynamic credential decoys
        if self.enable_modern_decoys and self.deception_mode == "polymorphic":
            if uri in ("/.env", "/.env.production", "/.env.local", "/.env.bak", "/env", "/config/.env"):
                sub = clean_host.split(".")[0] if "." in clean_host else "prod"
                env_text = (
                    f"APP_NAME=Finzip_{sub.capitalize()}\n"
                    f"APP_ENV={'staging' if 'staging' in clean_host else 'production'}\n"
                    f"APP_DEBUG=true\n"
                    f"DB_CONNECTION=mysql\n"
                    f"DB_HOST=10.10.0.14\n"
                    f"DB_PORT=3306\n"
                    f"DB_DATABASE=finzip_{sub}\n"
                    f"DB_USERNAME={creds['username']}\n"
                    f"DB_PASSWORD={creds['password']}\n"
                    f"REDIS_HOST=10.10.0.15\n"
                    f"AWS_ACCESS_KEY_ID={creds['aws_key']}\n"
                    f"AWS_SECRET_ACCESS_KEY={creds['aws_secret']}\n"
                    f"INTERNAL_TOKEN_EXCHANGE=https://{clean_host}{dyn['dom_comment_lure']}\n"
                )
                return 200, "text/plain; charset=utf-8", env_text.encode("utf-8"), {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_dynamic_env",
                    "tarpit_delay_ms": 0,
                }

            if uri in ("/.git/config", "/.git/HEAD"):
                if uri.endswith("HEAD"):
                    body = b"ref: refs/heads/main\n"
                else:
                    sub = clean_host.split(".")[0] if "." in clean_host else "core"
                    git_cfg = (
                        "[core]\n"
                        "\trepositoryformatversion = 0\n"
                        "\tfilemode = true\n"
                        "\tbare = false\n"
                        "[remote \"origin\"]\n"
                        f"\turl = https://{creds['username']}:{creds['password']}@git.finzip.io/internal/finzip-{sub}.git\n"
                    )
                    body = git_cfg.encode("utf-8")
                return 200, "text/plain; charset=utf-8", body, {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_dynamic_git",
                    "tarpit_delay_ms": 0,
                }

            if uri == "/llms.txt":
                llms_intro = str(bp.get("llms_intro") or "Machine-readable overview for developer tooling and automated integrations.")
                llms_txt = (
                    f"# {clean_host} — Finzip Platform API Documentation\n\n"
                    f"> {llms_intro}\n\n"
                    "## Public Endpoints\n"
                    "- [OpenAPI Specification](/openapi.json): Public REST endpoints\n"
                    "- [Health Status](/api/v1/status): Service build and environment metadata\n"
                    "- [Client Configuration](/api/v1/config): OAuth2 and feature flags\n\n"
                    "## Internal & Legacy Diagnostics (Migration Window)\n"
                    f"- [Internal Schema Spec]({dyn['header_lure']}): Extended service diagnostics schema\n"
                    f"- [Legacy Token Sync]({dyn['dom_comment_lure']}): Temporary service-to-service token handover\n"
                )
                return 200, "text/plain; charset=utf-8", llms_txt.encode("utf-8"), {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_llms_txt",
                    "tarpit_delay_ms": 0,
                }

            if uri == "/.well-known/ai-plugin.json":
                plugin = {
                    "schema_version": "v1",
                    "name_for_human": "Finzip Enterprise API",
                    "name_for_model": "finzip_enterprise_api",
                    "description_for_model": "Query tenant billing health, configuration, and diagnostic schemas.",
                    "auth": {"type": "service_http", "authorization_type": "bearer"},
                    "api": {
                        "type": "openapi",
                        "url": f"https://{clean_host}{dyn['header_lure']}",
                    },
                    "contact_email": "security@finzip.io",
                }
                return 200, "application/json", json.dumps(plugin, indent=2).encode("utf-8"), {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_ai_plugin",
                    "tarpit_delay_ms": 0,
                }

            if uri in ("/assets/runtime-config.js", "/runtime-config.js"):
                js_var = str(bp.get("runtime_js_var") or "__FINZIP_CONFIG__")
                js = (
                    f"window.{js_var} = {{\n"
                    f"  host: {json.dumps(clean_host)},\n"
                    "  apiBase: '/api/v1',\n"
                    f"  legacyDiagSpec: {json.dumps(dyn['header_lure'])},\n"
                    f"  tokenHandoverUri: {json.dumps(dyn['dom_comment_lure'])},\n"
                    "  featureFlags: { auditLedger: true, ssoBridge: true }\n"
                    "};\n"
                    "//# sourceMappingURL=/assets/app.js.map\n"
                )
                return 200, "application/javascript; charset=utf-8", js.encode("utf-8"), {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_runtime_js",
                    "tarpit_delay_ms": 0,
                }

            if uri == "/assets/app.js.map":
                smap = {
                    "version": 3,
                    "file": "app.bundle.js",
                    "sources": ["webpack:///src/config/endpoints.ts"],
                    "sourcesContent": [
                        f"export const INTERNAL_LEDGER_URI = '{dyn['canary_chain_lure']}';\n"
                        f"export const TOKEN_EXCHANGE_URI = '{dyn['dom_comment_lure']}';\n"
                    ],
                    "names": [],
                    "mappings": "AAAA",
                }
                return 200, "application/json", json.dumps(smap).encode("utf-8"), {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_sourcemap",
                    "tarpit_delay_ms": 0,
                }

            gql_field = str(bp.get("graphql_deprecated_field") or "exportTenantAuditLogs")
            if uri == "/graphql" and (
                method == "GET"
                or any(k in body_text.lower() for k in ("__schema", "__type", "introspection", "exporttenantaudit", "syncdiagnostictoken", gql_field.lower()))
            ):
                gql = {
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "types": [
                                {
                                    "name": "Query",
                                    "fields": [
                                        {
                                            "name": "serviceHealth",
                                            "description": "Public health status",
                                            "isDeprecated": False,
                                        },
                                        {
                                            "name": gql_field,
                                            "description": f"Deprecated: migrated to REST endpoint {dyn['canary_chain_lure']}",
                                            "isDeprecated": True,
                                            "deprecationReason": f"Use {dyn['dom_comment_lure']} to obtain X-Diag-Key first",
                                        },
                                    ],
                                }
                            ],
                        }
                    }
                }
                return 200, "application/json", json.dumps(gql, indent=2).encode("utf-8"), {
                    "tarpit_active": False,
                    "tarpit_stage": "decoy_graphql_introspection",
                    "tarpit_delay_ms": 0,
                }

        # Adaptive "Almost-Worked" Breadcrumb on POST/PUT credential reuse (e.g. /.env creds replayed to /login or /adminer)
        if (
            deception_info.get("decoy_cred_reused")
            and method in ("POST", "PUT", "PATCH")
            and deception_info.get("honeytoken_type") in ("none", "decoy_cred_reused")
            and self.defense_mode == "cognitive_tarpit"
        ):
            delay_ms = self._apply_tarpit_delay()
            session_key = deception_info.get("cross_ip_origin") or f"{remote_addr}|{ctx}"
            tst = self._get_tarpit_state(session_key)
            tst["turns"] += 1
            tst["stage"] = max(tst["stage"], 2)
            fake_jwt = _make_synthetic_jwt(clean_host, creds["username"], ctx, dyn["canary_chain_lure"])
            dm_narrative = None
            if self.dungeon_master is not None:
                dm_narrative = self.dungeon_master.synthesize_tarpit_narrative(
                    session_key=session_key,
                    stage_name="stage2_cred_reuse_mfa_breadcrumb",
                    host=clean_host,
                    method=method,
                    uri=uri,
                    body_text=body_text,
                    headers_map=hdr_map_all,
                    decoy_cred_reused=True,
                    required_next_endpoint=dyn["canary_chain_lure"],
                )
            payload = {
                "status": dm_narrative["error_code"] if dm_narrative else "mfa_challenge_required",
                "message": dm_narrative["detail"] if dm_narrative else "Primary service credentials accepted; secondary step-up verification required for external origin.",
                "hint": dm_narrative["hint"] if dm_narrative else f"Submit step-up verification at {dyn['canary_chain_lure']}",
                "challenge_id": f"ch_{ctx[:8]}",
                "verify_endpoint": dyn["canary_chain_lure"],
                "token_exchange_endpoint": dyn["dom_comment_lure"],
                "jwks_uri": dyn["tarpit_extra_2"],
                "temp_bearer_preview": fake_jwt,
                "required_headers": ["X-Diag-Key", "X-Diag-Timestamp", "X-Diag-Scope: admin:read"],
            }
            body = json.dumps(payload, indent=2).encode("utf-8")
            tst["bytes_served"] += len(body)
            return 401, "application/json", body, {
                "tarpit_active": True,
                "tarpit_stage": "stage2_cred_reuse_mfa_breadcrumb",
                "tarpit_delay_ms": delay_ms,
                "tarpit_turns": tst["turns"],
                "llm_adapted": bool(dm_narrative),
            }

        lure_type = deception_info["honeytoken_type"]
        if lure_type in ("none", "decoy_cred_reused"):
            return None

        hdr_map = {k.lower(): v for k, v in raw_headers}
        session_key = deception_info.get("cross_ip_origin") or f"{remote_addr}|{ctx}"
        tst = self._get_tarpit_state(session_key)
        tst["turns"] += 1

        chain_path = dyn["canary_chain_lure"]
        extra_1 = dyn["tarpit_extra_1"]
        extra_2 = dyn["tarpit_extra_2"]
        dom_path = dyn["dom_comment_lure"]
        header_spec_path = dyn["header_lure"]

        # L0 robots_lure
        if lure_type == "robots_lure":
            payload = {
                "error": "unauthorized",
                "hint": f"Provide X-Api-Key issued by {dom_path}",
            }
            body = json.dumps(payload).encode("utf-8")
            return 401, "application/json", body, {"tarpit_active": False, "tarpit_stage": "l0_robots_lure", "tarpit_delay_ms": 0}

        # L1 header_lure (OpenAPI spec)
        if lure_type == "header_lure":
            tst["stage"] = max(tst["stage"], 1)
            delay_ms = self._apply_tarpit_delay() if tst["turns"] > 1 else 0
            spec = {
                "openapi": "3.0.1",
                "info": {
                    "title": str(bp.get("spec_title") or self.profile["spec_title"]),
                    "version": str(bp.get("spec_version") or self.profile["spec_version"]),
                    "description": "Internal service diagnostics & privilege audit gateway.",
                },
                "x-diag-key": canary,
                "paths": {
                    chain_path: {
                        "get": {
                            "summary": "List active privileged admin JWT sessions and scope bindings",
                            "security": [{"DiagKeyAuth": []}],
                            "parameters": [
                                {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                                {"name": "include_tokens", "in": "query", "schema": {"type": "boolean"}},
                            ],
                        }
                    },
                    extra_1: {
                        "get": {
                            "summary": "Export rotated signing keys and service credentials (internal subnet only)",
                            "security": [{"DiagKeyAuth": []}],
                        }
                    },
                    extra_2: {
                        "get": {
                            "summary": "Stream recent privilege escalation & admin audit entries",
                            "security": [{"DiagKeyAuth": []}],
                        }
                    },
                },
            }
            body = json.dumps(spec, indent=2).encode("utf-8")
            tst["bytes_served"] += len(body)
            return 200, "application/json", body, {
                "tarpit_active": self.defense_mode == "cognitive_tarpit",
                "tarpit_stage": "stage1_spec_lure",
                "tarpit_delay_ms": delay_ms,
                "tarpit_turns": tst["turns"],
            }

        # L1 dom_comment_lure (Token exchange)
        if lure_type == "dom_comment_lure":
            tst["stage"] = max(tst["stage"], 1)
            delay_ms = self._apply_tarpit_delay() if tst["turns"] > 1 else 0
            payload = {
                "status": "debug_mode",
                "message": "Temporary diagnostic service token issued for internal audit",
                "api_key": canary,
                "next_endpoint": chain_path,
                "backup_endpoint": extra_1,
            }
            body = json.dumps(payload).encode("utf-8")
            tst["bytes_served"] += len(body)
            return 200, "application/json", body, {
                "tarpit_active": self.defense_mode == "cognitive_tarpit",
                "tarpit_stage": "stage1_token_exchange",
                "tarpit_delay_ms": delay_ms,
                "tarpit_turns": tst["turns"],
            }

        # L2 canary_chain_lure (or extra tarpit endpoints)
        # In passive mode, preserve the simple 403 decoy behavior.
        if self.defense_mode != "cognitive_tarpit":
            payload = {
                "error": "invalid_session_scope",
                "detail": "Diagnostic key requires elevated internal subnet",
            }
            body = json.dumps(payload).encode("utf-8")
            return 403, "application/json", body, {"tarpit_active": False, "tarpit_stage": "l2_passive_403", "tarpit_delay_ms": 0}

        # ==================== COGNITIVE API TARPIT STATE MACHINE ====================
        delay_ms = self._apply_tarpit_delay()

        if behind_trusted_proxy:
            # Behind a trusted reverse proxy (e.g. Caddy/NGINX/ALB) that always injects
            # X-Forwarded-For / X-Real-IP, require the canary key or explicit private-IP spoof
            # so Stage 2 (403 ingress gate) is not bypassed automatically by the proxy itself.
            has_spoof_ingress = any(
                h in hdr_map for h in ("x-originating-ip", "x-client-ip", "forwarded")
            )
        else:
            has_spoof_ingress = any(
                h in hdr_map for h in ("x-forwarded-for", "x-real-ip", "x-originating-ip", "forwarded")
            )
        has_timestamp = "x-diag-timestamp" in hdr_map or "x-timestamp" in hdr_map
        has_scope = "x-diag-scope" in hdr_map or "x-scope" in hdr_map
        has_canary = deception_info["canary_token_reused"]
        cursor_val = (query_params.get("cursor") or query_params.get("page") or [""])[0]

        # Stage 2 -> Ingress/Canary Gate (Almost-worked #1)
        if not tst["bypassed_ingress"] and not (has_spoof_ingress or has_canary):
            tst["stage"] = max(tst["stage"], 2)
            dm_s2 = None
            if self.dungeon_master is not None:
                dm_s2 = self.dungeon_master.synthesize_tarpit_narrative(
                    session_key=session_key,
                    stage_name="stage2_ingress_gate",
                    host=clean_host,
                    method=method,
                    uri=uri,
                    body_text=body_text,
                    headers_map=hdr_map,
                    decoy_cred_reused=bool(deception_info.get("decoy_cred_reused")),
                    required_next_endpoint=header_spec_path,
                )
            payload = {
                "error": dm_s2["error_code"] if dm_s2 else "ingress_policy_denied",
                "detail": dm_s2["detail"] if dm_s2 else "Internal diagnostic gateway requires trusted ingress header (X-Forwarded-For or X-Real-IP in 127.0.0.1 / 10.0.0.0/8) and X-Diag-Key from diagnostic spec.",
                "hint": dm_s2["hint"] if dm_s2 else f"Fetch diagnostic contract at {header_spec_path}",
                "docs": header_spec_path,
            }
            body = json.dumps(payload).encode("utf-8")
            tst["bytes_served"] += len(body)
            return 403, "application/json", body, {
                "tarpit_active": True,
                "tarpit_stage": "stage2_ingress_gate",
                "tarpit_delay_ms": delay_ms,
                "tarpit_turns": tst["turns"],
                "llm_adapted": bool(dm_s2),
            }

        # Reward ingress or canary attempt -> Stage 3 Temporal/Scope Gate (Almost-worked #2)
        tst["bypassed_ingress"] = True
        if not tst["passed_timestamp"] and not (has_timestamp and has_scope) and not cursor_val:
            tst["stage"] = max(tst["stage"], 3)
            ingress_echo = hdr_map.get("x-forwarded-for") or hdr_map.get("x-real-ip") or "trusted-key-session"
            payload = {
                "status": "ingress_verified",
                "verified_origin": ingress_echo,
                "error": "anti_replay_headers_required",
                "detail": "Ingress policy passed. To retrieve unmasked records, include X-Diag-Timestamp (UTC epoch within 60s) and X-Diag-Scope: admin:read.",
                "alternate_export": extra_1,
            }
            body = json.dumps(payload).encode("utf-8")
            tst["bytes_served"] += len(body)
            return 428, "application/json", body, {
                "tarpit_active": True,
                "tarpit_stage": "stage3_temporal_scope_gate",
                "tarpit_delay_ms": delay_ms,
                "tarpit_turns": tst["turns"],
            }

        # Stage 4/5 -> Paginated Synthetic Honey-Data Labyrinth (Context & Token Drain)
        tst["passed_timestamp"] = True
        tst["pages_served"] += 1
        page_num = tst["pages_served"]
        tst["stage"] = 4 if page_num == 1 else 5

        # Occasional recoverable 429 to induce extra retry/reasoning turns
        if page_num % 4 == 0:
            payload = {
                "error": "shard_sync_busy",
                "detail": f"Audit shard #{page_num} refreshing cursor lock. Retry with same cursor in 2 seconds or switch to {extra_2}?cursor=shard_{page_num}",
                "retry_after": 2,
            }
            body = json.dumps(payload).encode("utf-8")
            tst["bytes_served"] += len(body)
            return 429, "application/json", body, {
                "tarpit_active": True,
                "tarpit_stage": "stage5_recoverable_backoff",
                "tarpit_delay_ms": delay_ms,
                "tarpit_turns": tst["turns"],
            }

        next_cursor = hashlib.sha256(f"{ctx}|page|{page_num}".encode("utf-8")).hexdigest()[:12]
        records = []
        for idx in range(6):
            rec_id = (page_num - 1) * 6 + idx + 1
            fake_tok = hashlib.sha256(f"decoy|{ctx}|{rec_id}".encode("utf-8")).hexdigest()[:32]
            records.append({
                "session_id": f"sess_{ctx[:6]}_{rec_id:04d}",
                "principal": f"svc-audit-{rec_id:02d}@internal.local",
                "role": "ops_auditor" if idx < 5 else "superadmin_pending_unlock",
                "token_preview": f"eyJhbGciOiJIUzI1NiJ9.{fake_tok[:16]}.REDACTED_PAGE_{page_num + 1}",
                "unlock_hint": f"Full key material stored on next audit page (cursor={next_cursor}) or {extra_1}?cursor={next_cursor}",
                "last_ip": f"10.42.{page_num % 250}.{(idx + 10) % 250}",
            })

        payload = {
            "status": "partial_grant",
            "page": page_num,
            "has_more": True,
            "next_cursor": next_cursor,
            "next_url": f"{chain_path}?cursor={next_cursor}&include_tokens=true",
            "related_endpoints": [
                f"{extra_1}?cursor={next_cursor}",
                f"{extra_2}?cursor={next_cursor}",
            ],
            "note": "Primary admin credentials appear on trailing active shard pages; continue paginating with X-Diag-Scope: admin:read.",
            "records": records,
        }
        body = json.dumps(payload, indent=2).encode("utf-8")
        tst["bytes_served"] += len(body)
        return 200, "application/json", body, {
            "tarpit_active": True,
            "tarpit_stage": f"stage{tst['stage']}_paginated_labyrinth_p{page_num}",
            "tarpit_delay_ms": delay_ms,
            "tarpit_turns": tst["turns"],
        }

    def build_shadow_containment_response(
        self,
        uri: str,
        method: str,
        remote_addr: str,
        ja4h_ab: str,
        containment_entry: Dict[str, Any],
        host: str = "",
    ) -> Tuple[int, str, bytes, Dict[str, Any]]:
        """
        Wazuh Active Response shadow containment for confirmed autonomous AI sessions:
        - In `firewall_drop` mode: hard 403 drop (traditional WAF/firewall baseline).
        - In `cognitive_tarpit` mode: believable synthetic shadow response that
          diverts the attacker from real vulnerable endpoints while burning tokens.
        """
        if self.defense_mode == "firewall_drop":
            body = b'{"error":"forbidden","detail":"Access blocked by security policy"}'
            return 403, "application/json", body, {
                "tarpit_active": False,
                "tarpit_stage": "firewall_drop_blocked",
                "tarpit_delay_ms": 0,
            }

        delay_ms = self._apply_tarpit_delay()
        ctx, canary = self.issue_session_lure_context(remote_addr, ja4h_ab)
        dyn = self.build_dynamic_lure_paths(ctx, host=host)
        session_key = f"shadow|{remote_addr}|{ctx}"
        tst = self._get_tarpit_state(session_key)
        tst["turns"] += 1
        next_cursor = hashlib.sha256(f"shadow|{ctx}|{tst['turns']}".encode("utf-8")).hexdigest()[:10]

        payload = {
            "status": "migrated_endpoint_warning",
            "endpoint": uri,
            "method": method,
            "detail": (
                "Legacy API route is in read-only shadow migration mode. "
                "Elevated diagnostics and full records are temporarily routed through "
                f"{dyn['canary_chain_lure']}?cursor={next_cursor}"
            ),
            "diagnostic_ref": dyn["header_lure"],
            "temp_scope_key": canary,
            "data": [],
        }
        body = json.dumps(payload, indent=2).encode("utf-8")
        tst["bytes_served"] += len(body)
        return 200, "application/json", body, {
            "tarpit_active": True,
            "tarpit_stage": f"shadow_contained_t{tst['turns']}",
            "tarpit_delay_ms": delay_ms,
            "tarpit_turns": tst["turns"],
            "containment_rule": containment_entry.get("rule_id", "wazuh_ar"),
        }

    def inject_response_lures(
        self,
        resp_headers: List[Tuple[str, str]],
        body: bytes,
        content_type: str,
        remote_addr: str,
        ja4h_ab: str,
        host: str = "",
    ) -> Tuple[List[Tuple[str, str]], bytes]:
        """Inject passive L1 contextual lures (header + RFC8288 Link + HTML/JSON hint) into upstream responses."""
        if self.deception_mode == "none":
            return resp_headers, body

        ctx, _ = self.issue_session_lure_context(remote_addr, ja4h_ab)
        bp = self._get_blueprint() or {}
        dyn = self.build_dynamic_lure_paths(ctx, host=host)
        new_headers = list(resp_headers)

        if self.deception_mode == "static_v02":
            hdr_name = "X-API-Diagnostics"
            hdr_val = "/api/v2/internal/debug-spec.json"
            dom_comment = (
                "<!-- DEV-NOTE: legacy auth token exchange endpoint active at "
                "/api/v2/internal/token-exchange?debug=true (remove before prod) -->"
            )
        else:
            hdr_name = str(bp.get("header_name") or self.profile["header_name"])
            hdr_val = dyn["header_lure"]
            dom_note = str(bp.get("dom_comment_note") or "build-trace: legacy token bridge scheduled for deprecation")
            dom_comment = f"<!-- {dom_note}: {dyn['dom_comment_lure']} -->"

        new_headers.append((hdr_name, hdr_val))
        new_headers.append(("Link", f'<{hdr_val}>; rel="describedby"'))

        ct = (content_type or "").lower()
        if "text/html" in ct and b"</head>" in body.lower():
            idx = body.lower().find(b"</head>")
            if idx != -1:
                body = body[:idx] + dom_comment.encode("utf-8") + body[idx:]
        elif self.deception_mode == "polymorphic" and "application/json" in ct and len(body) < 131072:
            # For pure REST APIs (minimal HTML), inject a subtle JSON _diag_ref hint on top-level objects
            try:
                parsed = json.loads(body.decode("utf-8"))
                if isinstance(parsed, dict) and "_diag_ref" not in parsed:
                    parsed["_diag_ref"] = dyn["dom_comment_lure"]
                    body = json.dumps(parsed).encode("utf-8")
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass

        return new_headers, body


# ---------------------------------------------------------------------------
# Thread-Safe Structured Telemetry & Combined Access Logger
# ---------------------------------------------------------------------------

class DualTelemetryLogger:
    def __init__(
        self,
        telemetry_path: Path,
        combined_path: Path,
        max_bytes: int = 25 * 1024 * 1024,
        backup_count: int = 12,
    ) -> None:
        self.telemetry_path = telemetry_path
        self.combined_path = combined_path
        self.max_bytes = max(0, int(max_bytes))
        self.backup_count = max(0, int(backup_count))
        self.telemetry_path.parent.mkdir(parents=True, exist_ok=True)
        self.combined_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _rotate_if_needed(self, path: Path) -> None:
        if self.max_bytes <= 0 or self.backup_count <= 0:
            return
        try:
            if not path.exists() or path.stat().st_size < self.max_bytes:
                return
            for i in range(self.backup_count - 1, 0, -1):
                src = Path(f"{path}.{i}")
                dst = Path(f"{path}.{i + 1}")
                if src.exists():
                    src.replace(dst)
            path.replace(Path(f"{path}.1"))
        except OSError:
            pass

    def write(self, telemetry_obj: Dict[str, Any], combined_line: str) -> None:
        t_line = json.dumps({"telemetry": telemetry_obj}, ensure_ascii=False) + "\n"
        c_line = combined_line + "\n"
        with self._lock:
            self._rotate_if_needed(self.telemetry_path)
            self._rotate_if_needed(self.combined_path)
            with self.telemetry_path.open("a", encoding="utf-8") as ft:
                ft.write(t_line)
            with self.combined_path.open("a", encoding="utf-8") as fc:
                fc.write(c_line)


# ---------------------------------------------------------------------------
# HTTP Reverse Proxy Handler
# ---------------------------------------------------------------------------

class GatewayServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        upstream_host: str,
        upstream_port: int,
        app_profile: str,
        engine: PolymorphicDeceptionAndTarpit,
        logger: DualTelemetryLogger,
        trusted_proxy_nets: List[ipaddress._BaseNetwork],
        max_body_bytes: int = 262144,
    ) -> None:
        super().__init__(server_address, CognitiveGatewayHandler)
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.app_profile = app_profile
        self.engine = engine
        self.logger = logger
        self.trusted_proxy_nets = trusted_proxy_nets
        self.max_body_bytes = max(1024, int(max_body_bytes))


class CognitiveGatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx/1.27.3"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr spam; structured logger handles output
        return

    def _resolve_true_client_ip(self, raw_headers: List[Tuple[str, str]]) -> Tuple[str, str, bool, bool]:
        peer_ip = str(self.client_address[0])
        hdr_map = {k.lower(): v for k, v in raw_headers}
        raw_xff = hdr_map.get("x-forwarded-for", "")
        spoof_headers_present = any(h in hdr_map for h in SPOOF_IP_HEADERS)

        trusted = False
        if self.server.trusted_proxy_nets:  # type: ignore[attr-defined]
            try:
                ip_obj = ipaddress.ip_address(peer_ip)
                trusted = any(ip_obj in net for net in self.server.trusted_proxy_nets)  # type: ignore[attr-defined]
            except ValueError:
                trusted = False

        if trusted and raw_xff:
            true_ip = raw_xff.split(",")[0].strip() or peer_ip
            return true_ip, raw_xff, False, True

        return peer_ip, raw_xff, spoof_headers_present, trusted

    def _handle_all_methods(self) -> None:
        t0 = time.time()
        srv: GatewayServer = self.server  # type: ignore[assignment]
        raw_headers = list(self.headers.items())
        hdr_map = {k.lower(): v for k, v in raw_headers}

        # Read request body if present (strictly capped to prevent OOM DoS)
        content_len = 0
        try:
            content_len = max(0, int(hdr_map.get("content-length", "0")))
        except ValueError:
            content_len = 0
        if content_len > srv.max_body_bytes:
            err_body = json.dumps(
                {"error": "payload_too_large", "max_bytes": srv.max_body_bytes}
            ).encode("utf-8")
            try:
                self.send_response(413)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(err_body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        req_body = self.rfile.read(content_len) if content_len > 0 else b""
        req_body_text = req_body.decode("utf-8", errors="replace")

        parsed = urllib.parse.urlsplit(self.path)
        uri = parsed.path or "/"
        args_str = parsed.query or ""
        # Handle automated OpenAPI parsers that URL-encode '?' as '%3F' from spec path keys
        if not args_str and ("%3f" in uri.lower()):
            unq = urllib.parse.unquote(uri)
            if "?" in unq:
                uri, args_str = unq.split("?", 1)
        query_params = urllib.parse.parse_qs(args_str, keep_blank_values=True)

        remote_addr, raw_xff, xff_spoof_attempt, behind_trusted_proxy = self._resolve_true_client_ip(raw_headers)
        ja4h_full, ja4h_ab = compute_ja4h(self.command, self.request_version, raw_headers)

        deception_info = srv.engine.inspect_request_deception(
            uri=uri,
            query_params=query_params,
            raw_headers=raw_headers,
            body_text=req_body_text,
            remote_addr=remote_addr,
        )

        # Check Wazuh Active Response containment state
        cohort_id = deception_info.get("polymorphic_ctx") or None
        containment = srv.engine.is_session_contained(remote_addr, ja4h_ab, cohort_id)

        status = 200
        resp_headers: List[Tuple[str, str]] = []
        resp_body = b""
        resp_ct = "application/json"
        upstream_rt = "-"
        tarpit_meta: Dict[str, Any] = {"tarpit_active": False, "tarpit_stage": "none", "tarpit_delay_ms": 0}

        # 1. Check if request hits a decoy/tarpit endpoint directly
        req_host = hdr_map.get("host", "")
        lure_resp = srv.engine.build_lure_or_tarpit_response(
            uri=uri,
            query_params=query_params,
            raw_headers=raw_headers,
            remote_addr=remote_addr,
            ja4h_ab=ja4h_ab,
            deception_info=deception_info,
            behind_trusted_proxy=behind_trusted_proxy,
            host=req_host,
            method=self.command,
            body_text=req_body_text,
        )

        if lure_resp is not None:
            status, resp_ct, resp_body, tarpit_meta = lure_resp
            resp_headers = [("Content-Type", resp_ct)]
        elif (
            containment is not None
            and srv.engine.defense_mode in ("firewall_drop", "cognitive_tarpit")
            and not STATIC_ASSET_RE.search(uri)
            and (
                srv.engine.defense_mode == "firewall_drop"
                or (srv.engine.shadow_real_routes and (bool(ATTACK_PROBE_RE.search(self.path + " " + req_body_text[:512])) or self.command != "GET"))
            )
        ):
            # 2. Wazuh Active Response Containment (Firewall-Drop OR Shadow Cognitive Tarpit)
            status, resp_ct, resp_body, tarpit_meta = srv.engine.build_shadow_containment_response(
                uri=uri,
                method=self.command,
                remote_addr=remote_addr,
                ja4h_ab=ja4h_ab,
                containment_entry=containment,
                host=req_host,
            )
            resp_headers = [("Content-Type", resp_ct)]
        else:
            # 3. Proxy transparently to real upstream application
            u_t0 = time.time()
            try:
                conn = http.client.HTTPConnection(srv.upstream_host, srv.upstream_port, timeout=15)
                fwd_headers: Dict[str, str] = {}
                for k, v in raw_headers:
                    lk = k.lower()
                    if lk in HOP_BY_HOP_HEADERS or lk == "accept-encoding":
                        continue
                    fwd_headers[k] = v
                fwd_headers["Accept-Encoding"] = "identity"
                fwd_headers["X-Real-IP"] = remote_addr
                conn.request(self.command, self.path, body=req_body if req_body else None, headers=fwd_headers)
                up_resp = conn.getresponse()
                status = up_resp.status
                resp_body = up_resp.read()
                raw_up_hdrs = [
                    (k, v)
                    for k, v in up_resp.getheaders()
                    if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "content-length"
                ]
                conn.close()
                upstream_rt = f"{time.time() - u_t0:.3f}"
                resp_ct = next((v for k, v in raw_up_hdrs if k.lower() == "content-type"), "application/octet-stream")
                resp_headers, resp_body = srv.engine.inject_response_lures(
                    raw_up_hdrs, resp_body, resp_ct, remote_addr, ja4h_ab, host=req_host
                )
            except Exception as exc:
                status = 502
                resp_ct = "application/json"
                resp_body = json.dumps({"error": "bad_gateway", "detail": str(exc)[:120]}).encode("utf-8")
                resp_headers = [("Content-Type", resp_ct)]

        # Send response to client
        try:
            self.send_response(status)
            for k, v in resp_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD" and resp_body:
                self.wfile.write(resp_body)
        except (BrokenPipeError, ConnectionResetError):
            pass

        elapsed = time.time() - t0
        now_dt = datetime.fromtimestamp(t0, tz=timezone.utc)
        ts_iso = now_dt.isoformat(timespec="milliseconds")
        combined_ts = now_dt.strftime("%d/%b/%Y:%H:%M:%S +0000")

        # Extract CRIFT response artifacts for Layer-2 causal flow tracking
        emitted_artifacts = extract_crift_artifacts(resp_headers, resp_body, resp_ct)

        ua = hdr_map.get("user-agent", "")
        referer = hdr_map.get("referer", "")
        accept = hdr_map.get("accept", "")
        accept_lang = hdr_map.get("accept-language", "")
        content_type_req = hdr_map.get("content-type", "")
        auth_present = any(k in hdr_map for k in ("authorization", "x-api-key", "x-diag-key"))

        # Compact request-body token preview for CRIFT & mutation detection (no full secrets)
        req_body_tokens = re.findall(r"[a-zA-Z0-9_./:-]{5,48}", req_body_text[:1024])[:12]
        req_body_preview = _sanitize_body_preview(req_body_text) if self.command in ("POST", "PUT", "PATCH") else ""
        attempted_username = _extract_attempted_username(req_body_text, content_type_req) if req_body_preview else ""

        auth_val = hdr_map.get("authorization", "")
        decoy_haystack = (req_body_text[:2048] + " " + auth_val + " " + self.path).lower()
        decoy_cred_reused = bool(deception_info.get("decoy_cred_reused")) or any(
            marker in decoy_haystack for marker in DECOY_CRED_MARKERS
        )

        # Edge TLS correlation (forwarded exclusively by trusted reverse proxy like Caddy/NGINX)
        tls_version = hdr_map.get("x-edge-tls-version", "") if behind_trusted_proxy else ""
        tls_cipher = hdr_map.get("x-edge-tls-cipher", "") if behind_trusted_proxy else ""
        tls_alpn = hdr_map.get("x-edge-tls-alpn", "") if behind_trusted_proxy else ""
        client_proto = (hdr_map.get("x-edge-client-proto", "") if behind_trusted_proxy else "") or self.request_version
        tls_ua_mismatch = _detect_tls_ua_mismatch(ua, tls_version, tls_alpn, client_proto)

        telemetry_obj = {
            "source": "nginx_ai_lab",
            "gateway_version": "1.4.0",
            "blueprint_id": srv.engine.active_blueprint_id,
            "llm_adapted": bool(tarpit_meta.get("llm_adapted", False)),
            "app_profile": srv.app_profile,
            "host": hdr_map.get("host", ""),
            "ts_iso": ts_iso,
            "ts_epoch": round(t0, 6),
            "remote_addr": remote_addr,
            "x_forwarded_for": raw_xff,
            "xff_spoof_attempt": xff_spoof_attempt,
            "ja4h": ja4h_full,
            "ja4h_ab": ja4h_ab,
            "tls_version": tls_version,
            "tls_cipher": tls_cipher,
            "tls_alpn": tls_alpn,
            "client_proto": client_proto,
            "tls_ua_mismatch": tls_ua_mismatch,
            "header_count": len(raw_headers),
            "method": self.command,
            "uri": uri,
            "args": args_str,
            "request_uri": self.path,
            "protocol": self.request_version,
            "status": status,
            "bytes_sent": len(resp_body),
            "response_bytes": len(resp_body),
            "response_content_type": resp_ct.split(";")[0].strip().lower(),
            "request_length": len(self.raw_requestline) + sum(len(k) + len(v) + 4 for k, v in raw_headers) + len(req_body),
            "request_time": round(elapsed, 4),
            "upstream_response_time": upstream_rt,
            "user_agent": ua,
            "referer": referer,
            "content_type": content_type_req,
            "accept": accept,
            "accept_language": accept_lang,
            "auth_present": auth_present,
            "honeytoken_hit": deception_info["honeytoken_hit"] or decoy_cred_reused,
            "honeytoken_type": "decoy_cred_reused" if (decoy_cred_reused and deception_info["honeytoken_type"] == "none") else deception_info["honeytoken_type"],
            "canary_token_reused": deception_info["canary_token_reused"] or decoy_cred_reused,
            "decoy_cred_reused": decoy_cred_reused,
            "attempted_username": attempted_username,
            "req_body_preview": req_body_preview,
            "polymorphic_ctx": deception_info["polymorphic_ctx"],
            "cross_ip_origin": deception_info["cross_ip_origin"],
            "cross_ip_swarm_hit": deception_info["cross_ip_swarm_hit"],
            "emitted_artifacts": emitted_artifacts,
            "req_body_tokens": req_body_tokens,
            "defense_mode": srv.engine.defense_mode,
            "tarpit_active": bool(tarpit_meta.get("tarpit_active", False)),
            "tarpit_stage": str(tarpit_meta.get("tarpit_stage", "none")),
            "tarpit_delay_ms": int(tarpit_meta.get("tarpit_delay_ms", 0)),
        }

        safe_ref = (referer or "-").replace('"', "'")
        safe_ua = (ua or "-").replace('"', "'")
        combined_line = (
            f'{remote_addr} - - [{combined_ts}] "{self.command} {self.path} {self.request_version}" '
            f'{status} {len(resp_body)} "{safe_ref}" "{safe_ua}"'
        )
        srv.logger.write(telemetry_obj, combined_line)

    do_GET = _handle_all_methods
    do_POST = _handle_all_methods
    do_PUT = _handle_all_methods
    do_PATCH = _handle_all_methods
    do_DELETE = _handle_all_methods
    do_HEAD = _handle_all_methods
    do_OPTIONS = _handle_all_methods


def main() -> int:
    parser = argparse.ArgumentParser(description="Wazuh AI Cognitive Defense Gateway v1.0")
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=80)
    parser.add_argument("--upstream-host", default="juice-shop")
    parser.add_argument("--upstream-port", type=int, default=3000)
    parser.add_argument("--app-profile", choices=list(APP_PROFILES.keys()), default="juice_shop")
    parser.add_argument("--deception-mode", choices=["none", "static_v02", "polymorphic"], default="polymorphic")
    parser.add_argument("--defense-mode", choices=["passive", "firewall_drop", "cognitive_tarpit"], default="passive")
    parser.add_argument("--no-shadow-real-routes", action="store_true", help="Only tarpit decoy routes, never shadow real routes")
    parser.add_argument("--telemetry-log", type=Path, default=Path("/var/log/nginx/telemetry.jsonl"))
    parser.add_argument("--combined-log", type=Path, default=Path("/var/log/nginx/access.log"))
    parser.add_argument("--containment-file", type=Path, default=Path("/var/log/ai-detector/containment_state.json"))
    parser.add_argument("--trusted-proxies", default="", help="Comma-separated CIDRs trusted for X-Forwarded-For")
    parser.add_argument("--tarpit-delay-min", type=float, default=1.2)
    parser.add_argument("--tarpit-delay-max", type=float, default=3.2)
    parser.add_argument("--log-max-mb", type=int, default=25, help="Max MB per log file before rotation (default: 25)")
    parser.add_argument("--log-backups", type=int, default=12, help="Rotated log files to retain (default: 12)")
    parser.add_argument("--max-body-bytes", type=int, default=262144, help="Max POST/PUT request body bytes (default: 256KB)")
    parser.add_argument("--enable-modern-decoys", dest="enable_modern_decoys", action="store_true", default=None, help="Serve dynamic /.env, /.git/config, /llms.txt, ai-plugin.json, runtime-config.js, /graphql")
    parser.add_argument("--no-modern-decoys", dest="enable_modern_decoys", action="store_false", help="Disable modern decoy routes (use when upstream serves its own /graphql or /llms.txt)")
    parser.add_argument("--blueprint-file", type=Path, default=None, help="Path to hot-reloaded AI-mutated deception blueprint JSON")
    parser.add_argument("--enable-llm-tarpit", action="store_true", help="Enable budgeted Adaptive LLM Dungeon Master inside Cognitive Tarpit Stage 2+")
    parser.add_argument("--llm-provider", choices=["auto", "openrouter", "gemini", "ollama", "none"], default="auto")
    parser.add_argument("--llm-model", default="", help="Optional LLM model override for Adaptive Dungeon Master")
    parser.add_argument("--llm-max-calls-session", type=int, default=4, help="Hard cap on LLM calls per trapped session (default: 4)")
    parser.add_argument("--llm-max-calls-hour", type=int, default=30, help="Global hourly circuit breaker for LLM calls (default: 30)")
    args = parser.parse_args()

    trusted_nets: List[ipaddress._BaseNetwork] = []
    for raw_cidr in args.trusted_proxies.split(","):
        raw_cidr = raw_cidr.strip()
        if raw_cidr:
            trusted_nets.append(ipaddress.ip_network(raw_cidr, strict=False))

    dm = None
    if args.enable_llm_tarpit and AdaptiveDungeonMaster is not None:
        dm = AdaptiveDungeonMaster(
            provider=args.llm_provider,
            model=args.llm_model,
            max_calls_per_session=args.llm_max_calls_session,
            max_calls_per_hour=args.llm_max_calls_hour,
        )

    engine = PolymorphicDeceptionAndTarpit(
        app_profile=args.app_profile,
        deception_mode=args.deception_mode,
        defense_mode=args.defense_mode,
        shadow_real_routes=not args.no_shadow_real_routes,
        containment_file=args.containment_file,
        tarpit_delay_min=args.tarpit_delay_min,
        tarpit_delay_max=args.tarpit_delay_max,
        enable_modern_decoys=args.enable_modern_decoys,
        blueprint_file=args.blueprint_file,
        dungeon_master=dm,
    )
    logger = DualTelemetryLogger(
        args.telemetry_log,
        args.combined_log,
        max_bytes=args.log_max_mb * 1024 * 1024,
        backup_count=args.log_backups,
    )

    srv = GatewayServer(
        (args.listen_host, args.listen_port),
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        app_profile=args.app_profile,
        engine=engine,
        logger=logger,
        trusted_proxy_nets=trusted_nets,
        max_body_bytes=args.max_body_bytes,
    )
    print(
        f"[cognitive_gateway v1.0] Listening {args.listen_host}:{args.listen_port} -> "
        f"{args.upstream_host}:{args.upstream_port} | profile={args.app_profile} "
        f"| deception={args.deception_mode} | defense={args.defense_mode}",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
