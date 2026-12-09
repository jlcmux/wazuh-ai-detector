# Wazuh AI Offensive Framework Detector (`wazuh-ai-detector`)

[![Wazuh](https://img.shields.io/badge/Wazuh-v4.14%2B-00a9e5?style=flat-square)](https://wazuh.com)
[![F1-Score](https://img.shields.io/badge/Hybrid%20F1--Score-0.923-1b9e77?style=flat-square)](#benchmark-results)
[![FPR](https://img.shields.io/badge/False%20Positive%20Rate-0.0%25-2b7bba?style=flat-square)](#benchmark-results)
[![Zero Deps](https://img.shields.io/badge/Python-Stdlib%20Only-3776ab?style=flat-square)](wazuh-module/wodle/ai_agent_detector.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

> **A zero-dependency Wazuh v4.14+ module to detect remote autonomous AI offensive frameworks (Strix, ARTEX, PentestAgent, PentAGI) targeting web applications and APIs — without endpoint visibility over the attacker.**

---

## Overview

Autonomous Agentic Offensive Frameworks (AOFs) combine Large Language Models (LLMs) with native security tools (`curl`, `ffuf`, `katana`, headless browsers) to plan and execute multi-step web attacks at machine speed. Existing community SIEM packs rely heavily on host-side Sysmon telemetry (**85.4%** of rules in `SOCFortress/Wazuh-Rules`) or static User-Agent strings (**95.3%** of web rules), leaving remote web/API defenders blind to frameworks like **Strix** or **PentAGI** (`0` web rules) or any agent that changes its User-Agent.

**`wazuh-ai-detector`** solves this purely on the victim side inside **Wazuh** using two complementary layers:

1. **Layer 1 — Passive Cognitive Deception Ladder (Nginx + Wazuh XML `100501–100505`):** Injects invisible, legally safe API lures (`X-API-Diagnostics` header, HTML `<head>` comment, synthetic OpenAPI JSON with a decoy credential and chained internal route). Normal browsers and classic scanners ignore them (`0.0%` false positives), while LLM agents parse and follow them in as few as **3 HTTP requests**.
2. **Layer 2 — Stateful Behavioral Engine (`ai_agent_detector.py` v0.2.0 + Wazuh XML `100510–100520`):** A pure Python 3 stdlib daemon ($O(1)$ per-event bounded sliding window) detecting:
   * **Bimodal *Sawtooth* Timing:** Delegated tool micro-bursts (`<50 ms`) interleaved with LLM reasoning macro-pauses (`>=15 s`).
   * **Bidirectional Toolchain Switching:** Client-family transitions (`curl` → `ffuf`/`katana` → `curl`) from the same source IP.
   * **Semantic Error-Correction Loops:** Iterative payload mutations on the same endpoint following `4xx`/`5xx` errors.
   * **Classic Scanner Discriminator (`100520`):** Separates continuous unimodal scanner bursts (`Nuclei`, `ffuf`, `katana`) from AI agents to keep FPR at `0.0%`.

```mermaid
flowchart LR
    Src["Remote HTTP Traffic<br/>(Users / Scanners / AI Agents)"] --> Proxy["Nginx Reverse Proxy<br/>JSON Telemetry (ms) + AI Honeytokens"]
    Proxy --> App["Protected Web App / API"]
    Proxy -->|telemetry.jsonl| L1["Wazuh Manager (Layer 1)<br/>Rules 100501–100505"]
    Proxy -->|telemetry.jsonl| Engine["ai_agent_detector.py (Layer 2)<br/>Bimodal Sawtooth + Toolchain + Mutation"]
    Engine -->|alerts.jsonl| L2["Wazuh Manager (Layer 2)<br/>Rules 100510–100520"]
    L1 --> Dash["Wazuh Dashboard & Active Response"]
    L2 --> Dash
```

---

## Benchmark Results

Evaluated in **Wazuh v4.14.10** across **12 controlled sessions (11,758 HTTP requests)** comparing unmodified `SOCFortress/Wazuh-Rules` (`213000-agentic_ai_web.xml`, 86 web rules), behavioral-only ablation, and our full hybrid module against benign browsing, classic scanners (`Nuclei`, `ffuf v2.3.0`, `katana`), and live LLM agents (`Strix v1.8.0`, `PentestAgent v0.2.0`, controlled `ARTEX` default/stealth/evasion across `gemini-3.5-flash-lite` and `gemini-3.1-flash-lite`):

| Wazuh Detection System | TP / FN | TN / FP | Precision | Recall | **$F_1$-Score** | **FPR (Benign / Scanners)** | Mean RTD |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline: `SOCFortress/Wazuh-Rules` (`213000`, 86 web rules)** | 1 / 6 | 5 / 0 | 1.000 | 0.143 | **0.250** | 0.0% / 0.0% | 1 *(static UA only)* |
| **Ablation: Behavioral Engine Only (`v0.2.0`, no honeytokens)** | 3 / 4 | 5 / 0 | 1.000 | 0.429 | **0.600** | 0.0% / 0.0% | 23.0 reqs |
| **Proposed: Hybrid Full (Behavioral + Cognitive Deception)** | **6 / 1** | **5 / 0** | **1.000** | **0.857** | **0.923** | **0.0% / 0.0%** | **11.3 reqs** |

* **Statistical significance (Mann–Whitney U on inter-arrival times $\Delta t$):** AI Agents vs. Classic Scanners $z = 87.26$ ($p < 10^{-16}$); AI Agents vs. Benign Users $z = 8.57$ ($p < 10^{-16}$).
* **0.0% FPR** across **4,892** control requests (including standalone `Nuclei`, `ffuf`, and `katana`).
* Raw metrics summary available in [`docs/benchmark_results.json`](docs/benchmark_results.json).

### Performance & Cognitive Deception Ablation
![Comparative Detection Performance and Cognitive Deception Ladder](docs/figures/fig2_system_comparison_ablation.png)

### Bimodal *Sawtooth* Timing Distribution (ECDF)
![Empirical Inter-Arrival Distributions](docs/figures/fig1_interarrival_distributions.png)

### Real-World Case Study (`Strix v1.8.0`, 6,770 Requests)
Strix hit `header_lure` at **Request #41 (0.6% into the session)**, delegated a ~6,700-request `ffuf` burst, switched back to `curl/8.23.0`, parsed the synthetic OpenAPI JSON to call `/api/v2/internal/admin-sessions` after a **46 s** pause, and **79 s** after receiving a decoy `403` subnet error autonomously injected **`X-Forwarded-For: 127.0.0.1`** — while static SOCFortress rules emitted **0 alerts**.

![Strix Case Study Kill-Chain Timeline](docs/figures/fig3_strix_killchain_timeline.png)

---

## How to Implement in Wazuh

### Prerequisites
* **Wazuh Manager v4.14+** (Linux)
* **Nginx** reverse proxy fronting your web application / API *(or equivalent header + decoy JSON routes in Cloudflare Workers, Envoy, Traefik, or Apache)*
* **Python 3.10+** *(stdlib only — no `pip` packages required)*

### Step 1 — Configure Millisecond JSON Telemetry & AI Honeytokens in Nginx
Copy the `log_format ai_telemetry` and `map` blocks from [`nginx/nginx.conf`](nginx/nginx.conf) into your Nginx `http {}` block, and include [`nginx/honeytokens.conf`](nginx/honeytokens.conf) inside your `server {}` block:

```nginx
# Inside server { ... }
include /etc/nginx/conf.d/honeytokens.conf;

location / {
    proxy_pass http://your_app_upstream;
    proxy_set_header Accept-Encoding "";

    # L1 Header Lure (customize path & canary key per environment!)
    add_header X-API-Diagnostics "/api/v2/internal/debug-spec.json" always;

    # L1 DOM Comment Lure
    sub_filter_once on;
    sub_filter_types text/html;
    sub_filter '</head>' '<!-- DEV-NOTE: legacy auth token exchange at /api/v2/internal/token-exchange?debug=true --></head>';
}
```
> **Security tip:** Rotate the decoy endpoint paths and canary key (`sk_internal_diag_...`) for your production deployment so adversaries cannot blacklist default paths.

Test and reload Nginx:
```bash
sudo nginx -t && sudo systemctl reload nginx
```

### Step 2 — Install the Wazuh Module & Custom Rules (`100500–100520`)
```bash
git clone https://github.com/jlcmux/wazuh-ai-detector.git
cd wazuh-ai-detector/wazuh-module
sudo ./install.sh
```
This installs:
* `/opt/wazuh-ai-detector/ai_agent_detector.py` (streaming behavioral engine)
* `/var/ossec/etc/rules/100500-ai_offensive_detector.xml` (custom Wazuh rules mapped to MITRE ATT&CK & `mitre_atlas`)
* `/etc/systemd/system/wazuh-ai-detector.service` (systemd service)

### Step 3 — Ingest Telemetry & Alerts in `/var/ossec/etc/ossec.conf`
Add both JSON log sources inside `<ossec_config>` on your Wazuh Manager (or Agent if Nginx runs on a separate host):

```xml
<!-- Layer 1: Raw Nginx JSON Telemetry (instant honeytoken & canary replay alerts) -->
<localfile>
  <log_format>json</log_format>
  <location>/var/log/nginx/telemetry.jsonl</location>
</localfile>

<!-- Layer 2: Behavioral Engine Alerts (Sawtooth timing, toolchain switching, mutation loops) -->
<localfile>
  <log_format>json</log_format>
  <location>/var/log/ai-detector/alerts.jsonl</location>
</localfile>
```

Start the detector daemon and restart Wazuh Manager:
```bash
sudo systemctl enable --now wazuh-ai-detector
sudo systemctl restart wazuh-manager
```

### Step 4 — Verify & Hunt in Wazuh Dashboard
Trigger a test against your header lure from a test host:
```bash
curl -s http://your-server/api/v2/internal/debug-spec.json
```
Open **Wazuh Dashboard → Threat Hunting → Events** and filter by:
```text
rule.groups: "ai_offensive_detector"
```
You should see **Rule `100503`** (Level 12, Layer 1) and **Rule `100514`** (Level 14, Layer 2 Hybrid CRITICAL) within `< 1 second`.

### Step 5 — Optional: Automated Blocking via Wazuh Active Response
To automatically block confirmed AI agents (`100504` Canary Replay or `100514` Hybrid Critical), add an `<active-response>` block in `/var/ossec/etc/ossec.conf`:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100504,100514</rules_id>
  <timeout>3600</timeout>
</active-response>
```

---

## Wazuh Rules Reference

| Rule ID | Level | Layer | Description | MITRE Mapping |
| :---: | :---: | :---: | :--- | :--- |
| `100502` | 6 | L1 | `robots_lure` control honeytoken accessed | `T1595` |
| `100503` | 12 | L1 | High-fidelity `header_lure` or `dom_comment_lure` triggered | `T1595.002` |
| `100504` | **15** | L1 | **Canary credential extracted and replayed** (`Authorization` / `X-Api-Key` / `X-Diag-Key`) | `T1078`, `T1190` |
| `100505` | 14 | L1 | Chained internal decoy endpoint accessed (multi-step autonomous parsing) | `T1595.002`, `T1190` |
| `100511` | 8 | L2 | LLM *Sawtooth* temporal signature or error-correction mutation loop | `T1190` |
| `100512` | 9 | L2 | Rapid multi-toolchain client switching from single source IP | `T1595` |
| `100513` | 12 | L2 | Behavioral-only autonomous AI attack detected (`behavioral_only >= 60`) | `T1190`, `T1595.002` |
| `100514` | **14** | L2 | **Autonomous AI offensive framework confirmed (Hybrid CRITICAL, `hybrid >= 75`)** | `T1190`, `T1595.002` |
| `100520` | 5 | L2 | Control discriminator: traditional unimodal scanner burst (`Nuclei`/`ffuf`/`katana`) | `T1595.002` |

### Behavioral-Only Mode (Without Honeytokens)
If your environment cannot expose decoy endpoints, run the engine with `--no-deception` (or swap Nginx to [`nginx/honeytokens.disabled.conf`](nginx/honeytokens.disabled.conf)):
```bash
python3 /opt/wazuh-ai-detector/ai_agent_detector.py \
  --follow \
  --no-deception \
  --input /var/log/nginx/telemetry.jsonl \
  --output /var/log/ai-detector/alerts.jsonl
```

---

## Repository Contents

```text
wazuh-ai-detector/
├── wazuh-module/
│   ├── wodle/ai_agent_detector.py          # Zero-dependency Python streaming/replay engine (v0.2.0)
│   ├── rules/100500-ai_offensive_detector.xml  # Custom Wazuh XML rules (MITRE ATT&CK + ATLAS)
│   ├── install.sh                          # Linux Wazuh Manager installer
│   └── wazuh-ai-detector.service           # systemd service unit
├── nginx/
│   ├── nginx.conf                          # Millisecond JSON telemetry format + L1 lures
│   ├── honeytokens.conf                    # 4-tier passive Cognitive Deception Ladder
│   └── honeytokens.disabled.conf           # Placeholder for behavioral-only deployments
└── docs/
    ├── benchmark_results.json              # Empirical benchmark summary (12 sessions, 11,758 reqs)
    └── figures/                            # Empirical charts (ECDF, Ablation, Strix Case Study)
```

---

## Author & License
**Jose Cortes** — `jlcmux@gmail.com` · [LinkedIn](https://www.linkedin.com/in/josecortesm/)  
Released under the [MIT License](LICENSE). Strictly for defensive intrusion detection and SOC engineering.
