# Multi-Proxy & Multi-SIEM Integration Guide (v1.1.0)

`wazuh-ai-detector` v1.1.0 is **proxy-agnostic and SIEM-agnostic**. You can keep your existing reverse proxy (NGINX, Caddy, Envoy, Traefik, HAProxy) and your existing SIEM (Splunk, Microsoft Sentinel, Elastic, QRadar, Google SecOps/Chronicle, Wazuh, or any SOAR webhook) **without losing dynamic per-session lures or the Cognitive API Tarpit**.

---

## 1. Architecture: Keep Your Proxy, Isolate the Tarpit, Feed Any SIEM

```text
Client / AI Agent
   │
   ▼
[ Existing Reverse Proxy: NGINX (njs) / Caddy / Envoy / Traefik ]
   ├── 1. Normal user traffic ──► Real Application (with dynamic HMAC header + HTML DOM lure injected)
   ├── 2. Lure / Tarpit paths ──► Isolated Cognitive API Tarpit (drains attacker time & LLM tokens)
   └── 3. Async JSONL logs    ──► ai_agent_detector.py (--output-format ocsf|ecs|cef|syslog|wazuh)
                                       │
                                       ▼
                     Any SIEM / SOAR (Splunk, Sentinel, Elastic, QRadar, Wazuh, Shuffle)
```

---

## 2. Reverse-Proxy Connectors

### A. NGINX (`njs` + native `sub_filter` + Dynamic Shadow Containment) — Recommended
Files: [`connectors/nginx/ai_deception.js`](../connectors/nginx/ai_deception.js), [`connectors/nginx/nginx.conf`](../connectors/nginx/nginx.conf), [`connectors/nginx/docker-compose.nginx-demo.yml`](../connectors/nginx/docker-compose.nginx-demo.yml).

- **Wire-exact JA4H inside NGINX:** `ai_deception.js` reads `r.rawHeadersIn` before upstream normalization and computes authentic FoxIO `ja4h_ab`.
- **Dynamic per-session lures with zero app changes:** injects `X-API-Diagnostics: /api/v2/internal/debug-spec.json?ctx=<hmac>` and `<!-- DEV-NOTE: ... -->` into HTML `</head>` using `AI_GATEWAY_SECRET` shared with the isolated Tarpit.
- **Dynamic Shadow Containment (`@tarpit_shadow`, v1.2.0):** `ai_deception.js` caches `containment_state.json` (2s TTL, fail-open). Once `ai_agent_detector.py` confirms an AI session, NGINX transparently shadow-diverts that attacker's subsequent normal-app probes (`@tarpit_shadow`) into the isolated Tarpit while normal users continue reaching the real app untouched.
- **Quick local test:**
  ```bash
  docker compose -f connectors/nginx/docker-compose.nginx-demo.yml up -d
  curl -i http://localhost:8090/
  ```

### B. Cloudflare Worker (Global Edge + `HTMLRewriter` + KV Containment) — Cloud / SaaS
Files: [`connectors/cloudflare/worker.js`](../connectors/cloudflare/worker.js), [`connectors/cloudflare/wrangler.toml`](../connectors/cloudflare/wrangler.toml).

- **Zero npm dependencies:** uses Web Crypto API (`crypto.subtle`) HMAC-SHA256 + streaming `HTMLRewriter` (<1 ms overhead at 300+ PoPs).
- **Dynamic Shadow Containment via Cloudflare KV (`AI_CONTAINMENT_KV`):** diverts `/robots.txt`, `/api/v2/internal/*`, and any contained IP/cohort to your isolated `TARPIT_ORIGIN` while emitting async non-blocking JSON telemetry (`ctx.waitUntil`).

### C. Caddy v2
- **Passive behavioral ingestion:** use [`wazuh-module/tools/import_caddy_log.py`](../wazuh-module/tools/import_caddy_log.py) (proxy-aware for Go/Zap randomized header maps).
- **Full dynamic lures + Cognitive API Tarpit:** route target domains or lure paths through `cognitive_gateway.py` with `--trusted-proxies 172.16.0.0/12,127.0.0.1/32`:
  ```caddyfile
  api.example.com {
      reverse_proxy cognitive-gateway:8088 {
          header_up X-Forwarded-For {remote_host}
          header_up X-Real-IP {remote_host}
          header_down -Via
      }
  }
  ```

### D. Envoy / Traefik / HAProxy
- **Passive ingestion:** normalize JSON access logs via [`wazuh-module/tools/import_proxy_json.py`](../wazuh-module/tools/import_proxy_json.py) (auto-detects Traefik, Envoy, NGINX JSON, and Caddy v2).
- **Active lure/tarpit routing:** add a route rule forwarding `/robots.txt` and `/api/v2/internal/*` to the isolated `ai-tarpit:8088` service, and inject the response header lure at the gateway/middleware layer.

---

## 3. Universal SIEM Outputs (`--output-format`)

`ai_agent_detector.py` supports comma-separated multi-file inputs (e.g., correlating NGINX normal traffic with isolated Tarpit telemetry) and 5 standardized SIEM schemas plus network sinks:

| Target SIEM / Platform | Command Flags | Notes |
| :--- | :--- | :--- |
| **Splunk / Microsoft Sentinel / AWS Security Hub / CrowdStrike / Datadog** | `--output-format ocsf` | OCSF v1.3.0 Security Finding (`class_uid: 2001`), MITRE ATT&CK mapped (`T1595.002`, `T1190`, `T1036`, `T1090.003`). |
| **Elastic SIEM / OpenSearch / Kibana** | `--output-format ecs` | Elastic Common Schema v8.11 (`@timestamp`, `event.*`, `source.ip`, `threat.technique.*`). |
| **IBM QRadar / ArcSight / FortiSIEM / Sentinel CEF** | `--output-format cef` or `--output-format syslog --syslog-host <siem_ip> --syslog-port 514` | CEF:0 over file or RFC 5424 Syslog (UDP/TCP, fail-open). |
| **Wazuh SIEM (v4.14+)** | `--output-format wazuh` *(default)* | Native JSONL consumed by rules `100500–100535` + Active Response `ai-cognitive-tarpit.py`. |
| **SOAR (Shuffle, Tines, Cortex XSOAR, Slack, Teams)** | `--webhook-url https://soar.example.com/hook` | Non-blocking JSON POST (2s timeout, fail-open) alongside file output. |

### Example: Correlating NGINX + Isolated Tarpit into OCSF + Syslog + SOAR Webhook
```bash
python3 wazuh-module/wodle/ai_agent_detector.py \
  --follow \
  --input /var/log/ai-edge/nginx_telemetry.jsonl,/var/log/ai-edge/tarpit_telemetry.jsonl \
  --output /var/log/ai-edge/alerts_ocsf.jsonl \
  --output-format ocsf \
  --syslog-host 10.0.1.50 --syslog-port 514 --syslog-proto tcp \
  --webhook-url https://soar.internal/api/v1/hooks/ai-detector
```

---

## 4. Adaptive Human-Like Jitter Evaluation (48 Balanced Sessions, v1.2.0)

Full results: [`docs/adaptive_jitter_benchmark_48_sessions.json`](./adaptive_jitter_benchmark_48_sessions.json).

Across 48 balanced sessions (24 AI offensive including 10 adaptive human-like jitter agents with random `1.5–9.5s` delays, browser-header spoofing, `Nuclei` UA spoofing, and empty-UA variants; plus 24 hard-negative human, Corporate NAT, crawler, and classic scanner sessions):

| Detector Configuration | Adaptive-Jitter Suite (10 AI) | Hard Negatives (24 Controls) | Combined 48-Session F1 | Combined FPR |
| :--- | :---: | :---: | :---: | :---: |
| Pure Timing Bimodality Only | 0 / 10 (0.0%) | — | — | — |
| **Behavioral-Only v1.2** *(Mutations + CRIFT + JA4H, 0 honeytokens)* | **8 / 10 (80.0%)** | **0 / 24 FP** | **0.8837** | **0.0%** |
| **Hybrid Full v1.2** *(Behavioral + Polymorphic Deception)* | **9 / 10 (90.0%)** | **0 / 24 FP** | **0.9787** | **0.0%** |

Only the theoretical zero-signal extreme (random human sleep, single browser stack, zero attacks/errors/mutations/CRIFT, and avoiding every lure) evaded detection, honestly quantifying the behavioral detection boundary.
