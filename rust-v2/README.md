# `ai-sentinel` v2.0 (Rust Native + Envoy Proxy-Wasm)

Single-binary, Zero-Touch Out-of-Band & Moving-Target AI Offensive Defense Engine written in pure Rust.

## Workspace Crates

- **`crates/ai-sentinel-core`** — Pure Rust core (compiles to both native Linux and `wasm32-unknown-unknown`):
  - Wire-exact FoxIO **JA4H** + **TLS ClientHello JA4** parser + **TLS-vs-UA mismatch**
  - Scale-invariant log-space bimodality (**Otsu + Ashman's D + sawtooth cycles**)
  - Stateful Behavioral + **CRIFT** + Bayesian LLR detector with Corporate NAT, Passive Crawler, Two-Stage Burst, and **UA-Randomizer Scanner** anti-FP guards
  - Moving-Target Polymorphic Deception (`/<ns>/<ctx>/<slug>`, hot-reloaded AI blueprints, historical slug retention across rotations, per-session HMAC `/.env` & `/.git/config` credentials, `/llms.txt`, `/.well-known/ai-plugin.json`, `/assets/runtime-config.js`, `/graphql` introspection trap, 5-stage Cognitive API Tarpit, adaptive MFA/JWT POST breadcrumbs)
  - Universal multi-proxy log parsers (NGINX, Envoy, Caddy v2, Traefik, HAProxy, Apache, AWS ALB/CloudFront, Cloudflare Logpush, Gateway telemetry)
  - Universal SIEM exporters (**Wazuh JSON, OCSF v1.3.0, ECS v8.11, CEF:0, Syslog RFC 5424**)
- **`crates/ai-sentinel`** — Single static native binary with 4 subcommands:
  - `ai-sentinel proxy` — Async Tokio/Hyper reverse proxy / Tarpit-as-a-Service + Control-Plane API (`/_sentinel/v1/health`, `/_sentinel/v1/containment`) + hot-reload AI blueprints + Speed-2 budgeted LLM Dungeon Master + automatic `25MB x 12` log rotation + `256KB` POST body cap
  - `ai-sentinel ingest` — **Level 1 Zero-Touch Passive Log Sensor** (`--replay` or `--follow` -> Wazuh / OCSF / ECS / CEF / Syslog / Webhook)
  - `ai-sentinel tap` — **Level 2 Zero-Touch Passive PCAP / Traffic Mirror TAP** (pure Rust, zero `libpcap`! Extracts JA4 TLS ClientHello + wire-order HTTP JA4H + CRIFT directly from `.pcap` captures)
  - `ai-sentinel mutate` — **Speed 1 Control-Plane Moving-Target AI Blueprint Mutator** (OpenRouter / Gemini / Ollama local — zero API keys on edge!)
- **`crates/ai-sentinel-wasm`** — Sandboxed, *fail-open* **Envoy / Istio / Cilium / Kong / Kubernetes Gateway API `Proxy-Wasm`** filter (`ai_sentinel_wasm.wasm`) with drop-in [envoy.proxy-wasm.yaml](envoy.proxy-wasm.yaml).

## Build & Run

```bash
# Build native Rust binary + Envoy Proxy-Wasm filter + run all Rust tests
docker build -t ai-sentinel:2.0.0 .

# Level 1: Zero-touch passive log ingestion -> OCSF v1.3 alerts
docker run --rm -v /var/log/nginx:/logs:ro ai-sentinel:2.0.0 \
  ingest --input /logs/access.json --output-format ocsf

# Level 2: Zero-touch passive PCAP / Traffic Mirror TAP -> JA4 + JA4H + CRIFT
docker run --rm -v /opt/pcap:/pcap:ro ai-sentinel:2.0.0 \
  tap --pcap /pcap/capture.pcap --output-format ecs

# Speed 1: Control-plane Moving-Target AI Blueprint Mutator (zero keys on edge)
docker run --rm -e OPENROUTER="$OPENROUTER" -v "$PWD/config:/out" ai-sentinel:2.0.0 \
  mutate --output /out/active_blueprint.json --provider openrouter

# Level 3: Reverse Proxy / Tarpit-as-a-Service (with hot-reload AI blueprint & optional LLM Dungeon Master)
docker run -d --name ai-sentinel -p 8088:8088 \
  -v "$PWD/config:/opt/config:ro" \
  -v "$PWD/logs:/var/log/cognitive" \
  ai-sentinel:2.0.0 \
  proxy --listen 0.0.0.0:8088 --upstream-host web-origin --upstream-port 8000 \
  --blueprint-file /opt/config/active_blueprint.json \
  --trusted-proxies 172.16.0.0/12,127.0.0.1/32 \
  --siem-format ocsf --alerts-log /var/log/cognitive/alerts.jsonl
```
