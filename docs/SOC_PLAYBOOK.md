# SOC Operational Playbook & Incident Response Runbook (`wazuh-ai-detector` v1.0)

This playbook guides **SOC Tier 1–3 analysts** and **Detection Engineers** through safe production rollout, alert triage, threat hunting in Wazuh Dashboard, and Active Cognitive Tarpit management.

---

## 1. Safe Staged Production Rollout

| Phase | Duration | Gateway Config | Goal |
| :--- | :---: | :--- | :--- |
| **Phase 1: Shadow Observation** | 3–7 days | `AI_DECEPTION_MODE=none`, `AI_DEFENSE_MODE=passive` | Verify `0.0% FPR` on baseline traffic, Corporate NAT, CI/CD, and health probes using behavioral-only analytics (`100511`–`100513`, `100520`). |
| **Phase 2: Passive Polymorphic Deception** | 7 days | `AI_DECEPTION_MODE=polymorphic`, `AI_DEFENSE_MODE=passive` | Enable per-session HMAC lures (`100503`–`100506`) without altering upstream behavior; confirm zero interference with real browsers/APIs. |
| **Phase 3: Active Cognitive Tarpit** | Production | `AI_DECEPTION_MODE=polymorphic`, `AI_DEFENSE_MODE=cognitive_tarpit` | Enable Wazuh Active Response (`ai-cognitive-tarpit.py`) on Rules `100504,100505,100506,100513,100514,100531` to divert confirmed AI agents into the 5-stage synthetic labyrinth. |

> **CDN / Load Balancer Prerequisite:** If deployed behind Cloudflare, AWS ALB, or Nginx TLS terminator, **always** pass `--trusted-proxies "<cidr1>,<cidr2>"` (e.g., `10.0.0.0/8,172.16.0.0/12`). Never trust `X-Forwarded-For` from untrusted internet peers.

---

## 2. Alert Triage & Response Matrix (Rules `100502–100535`)

| Rule ID | Level | Trigger Meaning | Recommended SOC Action |
| :---: | :---: | :--- | :--- |
| **`100520`** | 5 (Info) | Traditional unimodal scanner (`Nuclei`, `ffuf`, `katana`, `Nikto`) | No Tier-2 escalation needed; log for threat intel / WAF rate-limit telemetry. |
| **`100502`** | 6 (Low) | `robots_lure` accessed (`/robots.txt` control) | Low-confidence signal (may include aggressive crawlers); monitor for escalation to `100503`+. |
| **`100507`** | 7 (Low) | Untrusted `X-Forwarded-For` / `X-Real-IP` spoofing on decoy | Strong indicator of automated bypass probing; correlate by `telemetry.remote_addr`. |
| **`100535`** | 8 (Info) | **Cognitive API Tarpit engaged** (`tarpit_active=true`) | Monitor `telemetry.tarpit_stage` (`stage1`–`stage5`) and `tarpit_delay_ms` to track attacker absorption & token drain. |
| **`100511` / `100512`** | 8–9 (Med) | Scale-invariant LLM sawtooth (`Ashman's D >= 2.2`) or non-browser toolchain switch | Pivot on `ai_detector.src_ip` and `ja4h_ab`; check if real app auth/API endpoints were targeted. |
| **`100532`** | 11 (High) | **JA4H Anti-Spoof:** multiple HTTP client stacks under identical `User-Agent` | High-confidence evasive automation; verify whether authorized red team or external attacker. |
| **`100503`** | 12 (High) | High-fidelity polymorphic `header_lure` or `dom_comment_lure` hit | Autonomous semantic parsing detected; inspect full session timeline (`telemetry.polymorphic_ctx`). |
| **`100513`** | 12 (High) | **Behavioral-Only High Confidence** (`score >= 60`, `P_ai >= 0.90`) | Auto-triggers `ai-cognitive-tarpit.py`; review Ashman's $D$, `crift_causal_hops`, and targeted real endpoints. |
| **`100505` / `100514`** | 14 (Crit) | **Confirmed Autonomous AI Offensive Framework** (Hybrid or Chained Lure) | **P1 Incident:** Verify containment in `containment_state.json`; audit real app logs for any pre-detection `200`/`500` exploit indicators. |
| **`100504` / `100506` / `100531`** | **15 (Crit)** | **Canary Credential Replay** or **Cross-IP Distributed Swarm** | **P1 Incident (Deterministic Proof):** Block/contain entire HMAC cohort (`cohort_id`) and all linked IPs (`cross_ip_origin` + `remote_addr`); preserve `telemetry.jsonl` for DFIR. |

---

## 3. Ready-to-Use Wazuh Dashboard / OpenSearch DQL Queries

* **All AI Offensive Detector alerts:**
  ```text
  rule.groups: "ai_offensive_detector"
  ```
* **Confirmed Critical AI Agents & Cross-IP Swarms (P1 Queue):**
  ```text
  rule.id: (100504 OR 100505 OR 100506 OR 100513 OR 100514 OR 100531)
  ```
* **Active Cognitive API Tarpit Telemetry (Token Drain Monitor):**
  ```text
  rule.id: 100535 AND data.telemetry.tarpit_active: true
  ```
* **JA4H Client-Stack Spoofing & Anti-Evasion Detections:**
  ```text
  rule.id: (100532 OR 100507)
  ```
* **Exclude Classic Scanners (Focus on Agentic Threats Only):**
  ```text
  rule.groups: "ai_offensive_detector" AND NOT rule.id: 100520
  ```

---

## 4. Managing Active Containment (`containment_state.json`)

* **Inspect currently contained IPs / cohorts:**
  ```bash
  cat /var/log/ai-detector/containment_state.json
  ```
* **View Wazuh Active Response audit log:**
  ```bash
  tail -n 30 /var/ossec/logs/active-responses.log | grep ai-cognitive-tarpit
  ```
* **Manually release a false-positive or authorized red-team IP:**
  Edit `/var/log/ai-detector/containment_state.json` (remove the entry or reset to `{"entries": []}`). The gateway reloads automatically on file `mtime` change (`<1 s`, zero restart required).
* **Rotate polymorphic HMAC secret (recommended monthly or post-incident):**
  Update `AI_GATEWAY_SECRET` in `/etc/default/wazuh-ai-gateway` and run `sudo systemctl restart wazuh-ai-gateway`.
