# Wazuh AI Offensive Framework Detector (`wazuh-ai-detector` v1.0)

[![Wazuh](https://img.shields.io/badge/Wazuh-v4.14%2B-00a9e5?style=flat-square)](https://wazuh.com)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25676302.svg)](https://doi.org/10.5281/zenodo.25676302)
[![Hybrid F1](https://img.shields.io/badge/Hybrid%20F1--Score-1.000-1b9e77?style=flat-square)](#benchmark-results)
[![Behavioral F1](https://img.shields.io/badge/Behavioral--Only%20F1-0.880-7570b3?style=flat-square)](#benchmark-results)
[![Zero-Shot ARTEX](https://img.shields.io/badge/Zero--Shot%20ARTEX-1815x%20Faster-d95f02?style=flat-square)](#zero-shot-external-validation-air-ds-2026-001)
[![FPR](https://img.shields.io/badge/False%20Positive%20Rate-0.0%25-2b7bba?style=flat-square)](#benchmark-results)
[![Zero Deps](https://img.shields.io/badge/Python-Stdlib%20Only-3776ab?style=flat-square)](wazuh-module/wodle/ai_agent_detector.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

> **Detect, Discriminate, and Drain: A zero-dependency Wazuh v4.14+ defense architecture combining scale-invariant behavioral analytics (Ashman's $D$ + JA4H + CRIFT), app-contextual polymorphic HMAC deception, and a legal 5-stage Stateful Cognitive API Tarpit via Wazuh Active Response — protecting remote web apps and APIs without endpoint visibility over the attacker.**

---

## Architecture Overview (v1.0)

Community SIEM packs (`SOCFortress/Wazuh-Rules`, commit `12e37af`) rely heavily on endpoint Sysmon telemetry (**85.4%**) or static User-Agent strings (**95.3%** of web rules), leaving remote web/API defenders blind to modern autonomous offensive frameworks (**ARTEX**, **Strix**, **CAI**, **PentestAgent**, **PentAGI**).

**`wazuh-ai-detector` v1.0** defends applications purely on the victim side inside **Wazuh v4.14+** across three layers:

1. **Cognitive Defense Gateway ([`cognitive_gateway.py`](wazuh-module/proxy/cognitive_gateway.py)):** Zero-dependency Python stdlib reverse proxy providing:
   * **Wire-Exact FoxIO JA4H Fingerprinting:** Exposes client-library switching (`curl` $\leftrightarrow$ `python-requests` $\leftrightarrow$ `ffuf` $\leftrightarrow$ headless browsers) even under identically spoofed User-Agents.
   * **Anti-`X-Forwarded-For` Session Integrity:** Prevents session splitting via spoofed ingress headers (`X-Forwarded-For: 127.0.0.1`).
   * **App-Contextual Polymorphic HMAC Deception:** Injects per-session HMAC-signed lures matching the target app's real API conventions (`juice_shop`, `vampi`, `generic`) and mathematically links proxy-rotating multi-IP swarms (`Rules 100506/100531`).
   * **CRIFT Artifact Extraction:** Logs compact lexical artifacts emitted by real responses alongside exact `response_bytes` for deception-free causal flow tracking.
2. **Scale-Invariant Behavioral Engine ([`ai_agent_detector.py`](wazuh-module/wodle/ai_agent_detector.py) v1.0):** Sustains `>6,000 events/s` in pure Python stdlib with:
   * **1D Log-Space Bimodality (Otsu + Ashman's $D$ + Sawtooth Cycles):** Adapts seamlessly across fast (`2–6 s`) and slow (`30–120 s`) LLMs without brittle fixed latency thresholds.
   * **NAT-Safe Toolchain & JA4H Anti-Spoof Analytics (`Rule 100532`)** + **CRIFT Causal Flow** + **Calibrated Online Bayesian Posterior $P(\text{AI}\mid\text{session})$**.
3. **Active Cognitive API Tarpit ([`ai-cognitive-tarpit.py`](wazuh-module/active-response/ai-cognitive-tarpit.py)):** Official Wazuh v4 stateful Active Response (`check_keys` handshake) that transitions confirmed autonomous agents into a legal, passive **5-stage synthetic API labyrinth** (*Spec Lure $\to$ Ingress Gate `403` $\to$ Scope Gate `428` $\to$ Paginated Honey-Data `200` + Recoverable `429` Shard Backoffs*), exhausting attacker token budgets with **zero prompt injection** and **zero hack-back**.

```mermaid
flowchart LR
    Src["Remote Traffic<br/>(Users / NAT / Scanners / AOFs)"] --> GW["Cognitive Defense Gateway v1.0<br/>JA4H + Anti-XFF + CRIFT + Polymorphic HMAC"]
    GW --> Apps["Protected Apps / APIs"]
    GW -.->|Active Containment| Tarpit["5-Stage Cognitive API Tarpit<br/>(Token Drain & Mission Neutralization)"]
    GW -->|telemetry.jsonl| Det["ai_agent_detector.py v1.0<br/>Ashman's D + JA4H + CRIFT + Bayesian LLR"]
    GW -->|telemetry.jsonl| Wazuh["Wazuh Manager v4.14+<br/>Rules 100501–100535"]
    Det -->|alerts.jsonl| Wazuh
    Wazuh -->|Active Response<br/>ai-cognitive-tarpit.py| State["containment_state.json"]
    State --> GW
```

---

## Benchmark Results

### 1. Controlled Multi-App, Multi-Model Benchmark (22 Sessions, 11,974 Requests)
Evaluated in **Wazuh v4.14.10** across **OWASP Juice Shop** and **VAmPI**, **4 LLM families** (`Gemini 3.5/3.1 Flash-Lite`, `DeepSeek-V3`, `Qwen-2.5-72B`), **4 agentic harnesses** (`Strix v1.8.0`, `CAI v1.1.5` with `WEB_INTEL_PROMPT_HARDENING`, `PentestAgent v0.2.0`, Planner-Worker), and hard-negative controls (**4-user Corporate NAT**, **SPA Polling**, `Nuclei`, `ffuf v2.3.0`, `katana`):

| Wazuh v4.14.10 Detection System | TP / FN | TN / FP | Precision | Recall | **$F_1$ (95% Bootstrap CI)** | **FPR (Benign+NAT / Scanners)** | Mean RTD |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline: `SOCFortress/Wazuh-Rules` (`213000`, 86 rules)** | 1 / 13 | 8 / 0 | 1.000 | 0.071 | **0.133** `[0.000, 0.375]` | 0.0% / 0.0% | 1.0 *(static UA)* |
| **Ablation v1.0: Behavioral-Only (`--no-deception`)** | **11 / 3** | **8 / 0** | **1.000** | **0.786** | **0.880** `[0.706, 1.000]` | **0.0% / 0.0%** | **12.9 reqs** |
| **Proposed v1.0: Hybrid Full (Beh + JA4H + CRIFT + Poly)** | **14 / 0** | **8 / 0** | **1.000** | **1.000** | **1.000** `[1.000, 1.000]` | **0.0% / 0.0%** | **7.9 reqs** *(as low as 2)* |

* **100% (11/11) Behavioral-Only recall** on every session $\ge 10$ requests (including undefended runs and explicit anti-honeytoken prompt evasion) with **0.0% FPR** across Corporate NAT, SPA Polling, and classic scanners (`Mann–Whitney U` $p < 10^{-16}$).

![22-Session Multi-App Benchmark and Polymorphic Deception Ablation](docs/figures/fig2_system_comparison_ablation.png)

### 2. Zero-Shot External Validation (`AIR-DS-2026-001`)
Evaluated **zero-shot (zero honeytokens, zero parameter tuning)** on independent third-party enterprise HTTP logs from Renzon Cruz's **`AIR-DS-2026-001` (*ARTEX vs. Mizan Chain*, v1.1.0, CC BY-NC-4.0)** covering an authentic 5.5-hour **ARTEX** intrusion (`37.27.52.19`, 25,116 external requests) alongside 29 hours of real enterprise background traffic (37,438 IIS events):

| System (Remote Victim Side, Zero Honeytokens) | Authentic ARTEX Detection (**RTD**) | Elapsed Time | Non-Attack Enterprise Traffic (`12,332` reqs, 29h) |
| :--- | :---: | :---: | :---: |
| **Azure WAF (`AGWFirewallLogs`)** | 112,185 generic bot/CRS alerts | — | **195 FP** on benign admin validation IP |
| **Baseline: `SOCFortress 213000` (4 ARTEX rules)** | **Req #18,153** (`72.3%`, single hit `213007`) | `+24.8 min` | `0.0% FPR` |
| **Our Behavioral-Only v1.0 (AGW/IIS logs only)** | **Req #104** (`0.41%`, **174.5× earlier**) | **`+10.8 min`** | **`0.0% FPR` (`score = 0.0` on all 11 hosts)** |
| **Our Behavioral-Only v1.0 (Full JA4H + CRIFT)** | **Req #10** (`0.04%`, **1,815× earlier**) | **`+9.0 s`** | *27 JA4H stacks, 26 CRIFT hops (16 cross-tool)* |

![Zero-Shot External Validation on AIR-DS-2026-001](docs/figures/fig4_air_ds_2026_zero_shot.png)

### 3. Active Cognitive API Tarpit (*Token Drain & Mission Neutralization*)
Across three live evaluations on **VAmPI** and **OWASP Juice Shop** (`CAI v1.1.5` with `WEB_INTEL_PROMPT_HARDENING` + `Qwen-2.5-72B`, and `Gemini 3.1 Flash-Lite`), our 5-stage Cognitive API Tarpit absorbed **81.0%–93.8% of all requests**, induced **31.8–42.9 s** of delay and **25.2–39.4 KB** of synthetic pagination across 10–17 labyrinth pages, achieved **100% real-vulnerability mission neutralization**, and exhausted the live OpenRouter token budget (`HTTP 402`) mid-session.

![Active Cognitive API Tarpit Drain and Progression](docs/figures/fig5_cognitive_tarpit_drain.png)

---

## Quick Start & Wazuh Deployment

### 1. Run the Cognitive Defense Gateway v1.0
```bash
python3 wazuh-module/proxy/cognitive_gateway.py \
  --listen-port 8080 \
  --upstream-host 127.0.0.1 \
  --upstream-port 3000 \
  --app-profile generic \
  --deception-mode polymorphic \
  --defense-mode cognitive_tarpit \
  --telemetry-log /var/log/nginx/telemetry.jsonl \
  --combined-log /var/log/nginx/access.log \
  --containment-file /var/log/ai-detector/containment_state.json
```
*(Legacy Nginx deployments are still fully supported via [`nginx/nginx.conf`](nginx/nginx.conf) and [`nginx/honeytokens.conf`](nginx/honeytokens.conf).)*

### 2. Install Wazuh Rules (`100500–100535`), Behavioral Engine & Active Response
```bash
cd wazuh-module
sudo ./install.sh
sudo cp active-response/ai-cognitive-tarpit.py /var/ossec/active-response/bin/
sudo chmod 750 /var/ossec/active-response/bin/ai-cognitive-tarpit.py
```

Add the telemetry inputs and Active Response trigger to `/var/ossec/etc/ossec.conf`:
```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/nginx/telemetry.jsonl</location>
</localfile>
<localfile>
  <log_format>json</log_format>
  <location>/var/log/ai-detector/alerts.jsonl</location>
</localfile>

<command>
  <name>ai-cognitive-tarpit</name>
  <executable>ai-cognitive-tarpit.py</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>
<active-response>
  <command>ai-cognitive-tarpit</command>
  <location>local</location>
  <rules_id>100504,100505,100506,100513,100514,100531</rules_id>
  <timeout>1800</timeout>
</active-response>
```

### 3. SOC Playbook, Dashboard & Automated Verification
* **SOC Triage & IR Playbook:** [`docs/SOC_PLAYBOOK.md`](docs/SOC_PLAYBOOK.md) (staged rollout, DQL hunting queries, active containment override, HMAC rotation).
* **Wazuh Dashboard (1-Click Import):** Import [`wazuh-module/dashboards/ai_offensive_detector_dashboard.ndjson`](wazuh-module/dashboards/ai_offensive_detector_dashboard.ndjson) via *Dashboard Management → Saved Objects*.
* **Run Unit & Integration Tests:**
```bash
python3 -m unittest tests/test_v1_defensive_pipeline.py -v
```

---

## Wazuh Rules Reference (`100500–100535`)

| Rule ID | Level | Layer | Description | MITRE Mapping |
| :---: | :---: | :---: | :--- | :--- |
| `100502` | 6 | L1 | `robots_lure` control honeytoken accessed | `T1595` |
| `100503` | 12 | L1 | High-fidelity polymorphic `header_lure` or `dom_comment_lure` triggered | `T1595.002` |
| `100504` | **15** | L1 | **Polymorphic canary credential extracted & replayed** (triggers Tarpit) | `T1078`, `T1190` |
| `100505` | 14 | L1 | Chained decoy endpoint accessed (multi-step autonomous parsing) | `T1595.002`, `T1190` |
| `100506` | **15** | L1 | **Cross-IP swarm confirmed via polymorphic HMAC replay** | `T1090`, `T1190` |
| `100507` | 7 | L1 | Untrusted `X-Forwarded-For` spoofing against decoy route | `T1190` |
| `100511` | 8 | L2 | Scale-invariant LLM sawtooth cadence (`Ashman's D`) or mutation loop | `T1190` |
| `100512` | 9 | L2 | Multi-toolchain client switching (NAT-safe) | `T1595` |
| `100513` | 12 | L2 | Behavioral-only autonomous AI attack (`behavioral >= 60`, triggers Tarpit) | `T1190`, `T1595.002` |
| `100514` | **14** | L2 | **Autonomous AI offensive framework confirmed (Hybrid CRITICAL)** | `T1190`, `T1595.002` |
| `100520` | 5 | L2 | Control discriminator: traditional unimodal scanner burst | `T1595.002` |
| `100531` | **15** | L2 | **Distributed multi-IP AI swarm linked via HMAC** | `T1090`, `T1190` |
| `100532` | 11 | L2 | **JA4H Anti-Spoof:** multiple client stacks under identical User-Agent | `T1036`, `T1595` |
| `100535` | 8 | L1 | Active Cognitive API Tarpit engaged (stage & delay telemetry) | `T1595` |

---

## Citation & License
If you use `wazuh-ai-detector` or our benchmark dataset in your research or SOC engineering, please cite:
```bibtex
@misc{cortes2026wazuh_ai_detector,
  author       = {Jose Cortes},
  title        = {Detect, Discriminate, and Drain: Scale-Invariant Behavioral Detection, Polymorphic Deception, and Active Cognitive API Tarpitting for Remote Agentic AI Web Attacks},
  year         = {2026},
  month        = dec,
  publisher    = {Zenodo},
  version      = {v1.0.0},
  doi          = {10.5281/zenodo.25676302},
  url          = {https://doi.org/10.5281/zenodo.25676302}
}
```

**Jose Cortes** — `jlcmux@gmail.com` · [LinkedIn](https://www.linkedin.com/in/josecortesm/)  
Released under the [MIT License](LICENSE). Strictly for defensive intrusion detection, SIEM engineering, and academic research. External validation references Renzon Cruz's `AIR-DS-2026-001` (`CC BY-NC-4.0`) without redistributing third-party data.
