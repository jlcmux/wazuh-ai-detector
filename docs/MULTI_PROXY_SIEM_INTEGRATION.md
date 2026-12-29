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

### A. NGINX (`njs` + native `sub_filter` + Isolated Tarpit) — Recommended
Files: [`connectors/nginx/ai_deception.js`](../connectors/nginx/ai_deception.js), [`connectors/nginx/nginx.conf`](../connectors/nginx/nginx.conf), [`connectors/nginx/docker-compose.nginx-demo.yml`](../connectors/nginx/docker-compose.nginx-demo.yml).

- **Wire-exact JA4H inside NGINX:** `ai_deception.js` reads `r.rawHeadersIn` before upstream normalization and computes authentic FoxIO `ja4h_ab`.
- **Dynamic per-session lures with zero app changes:** injects `X-API-Diagnostics: /api/v2/internal/debug-spec.json?ctx=<hmac>` and `<!-- DEV-NOTE: ... -->` into HTML `</head>` using `AI_GATEWAY_SECRET` shared with the isolated Tarpit.
- **Quick local test:**
  ```bash
  docker compose -f connectors/nginx/docker-compose.nginx-demo.yml up -d
  curl -i http://localhost:8090/
  ```

### B. Caddy v2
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

### C. Envoy / Traefik / HAProxy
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
