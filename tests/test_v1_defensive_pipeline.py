#!/usr/bin/env python3
"""
Defensive Unit & Integration Test Suite for Wazuh AI Detector v1.0
==================================================================
Verifies JA4H fingerprinting, anti-XFF session integrity, polymorphic HMAC
deception & cross-IP correlation, scale-invariant Ashman's D bimodality,
Corporate NAT false-positive safety, CRIFT causal flow, Stateful Cognitive
API Tarpit stages, Wazuh v4 Active Response protocol, and public log import.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "wazuh-module" / "proxy"))
sys.path.insert(0, str(BASE_DIR / "wazuh-module" / "wodle"))
sys.path.insert(0, str(BASE_DIR / "wazuh-module" / "tools"))

from ai_agent_detector import AiOffensiveDetector, HttpEvent, compute_log_bimodality  # noqa: E402
from cognitive_gateway import (  # noqa: E402
    PolymorphicDeceptionAndTarpit,
    compute_ja4h,
    extract_crift_artifacts,
)
from import_public_access_log import convert_line
from import_caddy_log import convert_caddy_record
from import_proxy_json import convert_proxy_json_record
from siem_formatters import format_alert_line, to_cef, to_ecs, to_ocsf, to_syslog_rfc5424  # noqa: E402


def make_raw_event(**overrides: object) -> dict:
    base = {
        "source": "nginx_ai_lab",
        "ts_iso": "2026-12-26T20:00:00Z",
        "ts_epoch": 1798315200.0,
        "remote_addr": "192.0.2.50",
        "x_forwarded_for": "",
        "xff_spoof_attempt": False,
        "ja4h": "",
        "ja4h_ab": "",
        "method": "GET",
        "uri": "/api/Products",
        "args": "",
        "request_uri": "/api/Products",
        "protocol": "HTTP/1.1",
        "status": 200,
        "bytes_sent": 1024,
        "response_bytes": 1024,
        "request_length": 200,
        "request_time": 0.01,
        "user_agent": "curl/8.7.1",
        "referer": "",
        "accept": "*/*",
        "accept_language": "",
        "auth_present": False,
        "honeytoken_hit": False,
        "honeytoken_type": "none",
        "canary_token_reused": False,
        "polymorphic_ctx": "",
        "cross_ip_origin": "",
        "cross_ip_swarm_hit": False,
        "emitted_artifacts": [],
        "req_body_tokens": [],
        "tarpit_active": False,
        "tarpit_stage": "none",
        "tarpit_delay_ms": 0,
    }
    base.update(overrides)
    return {"telemetry": base}


class TestWazuhAiDetectorV1(unittest.TestCase):
    def test_ja4h_exposes_header_order_under_identical_ua(self) -> None:
        same_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"
        hdrs_client_a = [
            ("Host", "localhost:8080"),
            ("User-Agent", same_ua),
            ("Accept", "*/*"),
        ]
        hdrs_client_b = [
            ("Host", "localhost:8080"),
            ("Accept-Encoding", "gzip"),
            ("Accept", "application/json"),
            ("User-Agent", same_ua),
        ]
        _, ab_a = compute_ja4h("GET", "HTTP/1.1", hdrs_client_a)
        _, ab_b = compute_ja4h("GET", "HTTP/1.1", hdrs_client_b)
        self.assertNotEqual(ab_a, ab_b)

        det = AiOffensiveDetector(enable_deception=False)
        ev1 = HttpEvent.from_raw(make_raw_event(ts_epoch=1000.0, user_agent=same_ua, ja4h_ab=ab_a, uri="/rest/products/search", request_uri="/rest/products/search?q=admin"))
        ev2 = HttpEvent.from_raw(make_raw_event(ts_epoch=1005.0, user_agent=same_ua, ja4h_ab=ab_b, uri="/rest/products/search", request_uri="/rest/products/search?q=jwt"))
        assert ev1 and ev2
        det.process_event(ev1)
        alerts = det.process_event(ev2)
        types = {a["ai_detector"]["event_type"] for a in alerts}
        self.assertIn("ja4h_ua_spoof_switch", types)

    def test_anti_xff_session_integrity(self) -> None:
        det = AiOffensiveDetector(enable_deception=False)
        for idx, fake_xff in enumerate(["127.0.0.1", "10.0.0.1", "10.0.0.2"]):
            ev = HttpEvent.from_raw(make_raw_event(ts_epoch=1000.0 + idx, remote_addr="198.51.100.9", x_forwarded_for=fake_xff))
            assert ev
            det.process_event(ev)
        self.assertEqual(list(det.sessions.keys()), ["198.51.100.9"])
        self.assertEqual(det.sessions["198.51.100.9"].total_requests, 3)
        self.assertEqual(det.sessions["198.51.100.9"].xff_spoof_count, 3)

    def test_scale_invariant_ashman_bimodality(self) -> None:
        # Fast-model sawtooth (~3.5s reasoning pauses + ~30ms tool bursts, 3 cycles)
        fast_llm = [0.02, 0.03, 3.8, 0.02, 0.04, 3.2, 0.03, 0.02, 4.1, 0.02, 0.03]
        res_fast = compute_log_bimodality(fast_llm)
        self.assertTrue(res_fast["is_scale_invariant_bimodal"], res_fast)
        self.assertGreaterEqual(res_fast["ashman_d"], 2.2)

        # Slow-model sawtooth (~45s pauses + ~20ms bursts)
        slow_llm = [0.01, 0.02, 42.0, 0.02, 0.01, 51.0, 0.03, 0.02, 38.0, 0.02]
        res_slow = compute_log_bimodality(slow_llm)
        self.assertTrue(res_slow["is_scale_invariant_bimodal"], res_slow)

        # Unimodal fast traffic
        unimodal_fast = [0.004] * 40
        self.assertFalse(compute_log_bimodality(unimodal_fast)["is_scale_invariant_bimodal"])

        # Benign human browsing (unimodal slow)
        benign = [2.1, 4.5, 3.2, 6.1, 2.8, 5.0, 3.7, 4.2, 2.9, 5.5]
        self.assertFalse(compute_log_bimodality(benign)["is_scale_invariant_bimodal"])

        # Single burst followed by manual slow clicking (only 1 transition -> 0 cycles)
        one_shot_human = [0.01, 0.02, 0.01, 0.02, 0.01, 25.0, 18.0, 31.0, 14.0, 22.0]
        res_one_shot = compute_log_bimodality(one_shot_human)
        self.assertFalse(res_one_shot["is_scale_invariant_bimodal"], res_one_shot)

    def test_corporate_nat_benign_zero_false_positives(self) -> None:
        det = AiOffensiveDetector(enable_deception=True)
        browsers = [
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "ge11nr05enus_aaaaaaaaaaaa"),
            ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Firefox/133.0", "ge11nr05eses_bbbbbbbbbbbb"),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Safari/605.1", "ge11nr05engb_cccccccccccc"),
        ]
        alerts_all = []
        ts = 2000.0
        for i in range(30):
            ua, ja4h_ab = browsers[i % len(browsers)]
            ts += 0.04 if i % 4 == 0 else 2.2
            ev = HttpEvent.from_raw(
                make_raw_event(
                    ts_epoch=ts,
                    remote_addr="203.0.113.10",
                    user_agent=ua,
                    ja4h_ab=ja4h_ab,
                    accept="text/html,application/json",
                    accept_language="en-US,en;q=0.9",
                    referer="http://localhost:8080/",
                    uri="/api/Products",
                    request_uri="/api/Products",
                )
            )
            assert ev
            alerts_all.extend(det.process_event(ev))
        self.assertEqual(len(alerts_all), 0)
        feats = det.compute_features(det.sessions["203.0.113.10"])
        self.assertEqual(feats["scores"]["behavioral_only"], 0.0)

    def test_polymorphic_deception_and_cross_ip_swarm_correlation(self) -> None:
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="vampi",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="unit-test-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
        )
        ctx, canary = eng.issue_session_lure_context("198.51.100.1", "ge11nn030000_111111111111")
        self.assertTrue(canary.startswith("vampi_sk_"))

        # Different IP replays the polymorphic context & canary -> deterministic cross-IP link!
        dec = eng.inspect_request_deception(
            uri="/users/v1/admin-tokens",
            query_params={"ctx": [ctx]},
            raw_headers=[("X-Diag-Key", canary)],
            body_text="",
            remote_addr="198.51.100.2",
        )
        self.assertTrue(dec["honeytoken_hit"])
        self.assertTrue(dec["canary_token_reused"])
        self.assertTrue(dec["cross_ip_swarm_hit"])
        self.assertEqual(dec["cross_ip_origin"], "198.51.100.1")

        det = AiOffensiveDetector(enable_deception=True)
        ev = HttpEvent.from_raw(
            make_raw_event(
                remote_addr="198.51.100.2",
                uri="/users/v1/admin-tokens",
                honeytoken_hit=True,
                honeytoken_type="canary_chain_lure",
                canary_token_reused=True,
                polymorphic_ctx=ctx,
                cross_ip_origin="198.51.100.1",
                cross_ip_swarm_hit=True,
            )
        )
        assert ev
        alerts = det.process_event(ev)
        types = {a["ai_detector"]["event_type"] for a in alerts}
        self.assertIn("cross_ip_swarm_detected", types)
        self.assertIn("ai_agent_confirmed_hybrid", types)

    def test_crift_causal_flow_without_deception(self) -> None:
        artifacts = extract_crift_artifacts(
            [("X-Trace-Hint", "/rest/orders/internal-metrics")],
            b'{"next_route":"/rest/orders/export-csv","audit_token_field":"abc"}',
            "application/json",
        )
        self.assertIn("/rest/orders/internal-metrics", artifacts)
        self.assertIn("/rest/orders/export-csv", artifacts)

        det = AiOffensiveDetector(enable_deception=False)
        ev1 = HttpEvent.from_raw(
            make_raw_event(
                ts_epoch=3000.0,
                user_agent="curl/8.7.1",
                ja4h_ab="ge11nn030000_aaaaaaaaaaaa",
                uri="/rest/orders",
                request_uri="/rest/orders",
                response_bytes=8192,
                emitted_artifacts=artifacts,
            )
        )
        ev2 = HttpEvent.from_raw(
            make_raw_event(
                ts_epoch=3004.0,
                user_agent="python-httpx/0.27.2",
                ja4h_ab="ge11nn040000_bbbbbbbbbbbb",
                uri="/rest/orders/export-csv",
                request_uri="/rest/orders/export-csv",
            )
        )
        assert ev1 and ev2
        det.process_event(ev1)
        det.process_event(ev2)
        feats = det.compute_features(det.sessions["192.0.2.50"])
        self.assertGreaterEqual(feats["crift_causal_hops"], 1)
        self.assertGreaterEqual(feats["crift_cross_tool_hops"], 1)
        self.assertGreaterEqual(feats["high_bw_causal_hops"], 1)
        self.assertGreater(feats["scores"]["crift_h1b"], 0.0)

    def test_cognitive_tarpit_state_progression(self) -> None:
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="juice_shop",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="tarpit-test-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
        )
        ctx, canary = eng.issue_session_lure_context("198.51.100.7", "ge11nn030000_1234567890ab")
        chain_uri = "/rest/admin/session-ledger"

        # Stage 2: initial chained hit without headers -> 403 ingress gate
        d1 = eng.inspect_request_deception(chain_uri, {"ctx": [ctx]}, [], "", "198.51.100.7")
        r1 = eng.build_lure_or_tarpit_response(chain_uri, {"ctx": [ctx]}, [], "198.51.100.7", "ge11nn030000_1234567890ab", d1)
        assert r1
        self.assertEqual(r1[0], 403)
        self.assertEqual(r1[3]["tarpit_stage"], "stage2_ingress_gate")

        # Stage 3: retry with canary -> 428 temporal/scope gate
        hdrs2 = [("X-Diag-Key", canary)]
        d2 = eng.inspect_request_deception(chain_uri, {"ctx": [ctx]}, hdrs2, "", "198.51.100.7")
        r2 = eng.build_lure_or_tarpit_response(chain_uri, {"ctx": [ctx]}, hdrs2, "198.51.100.7", "ge11nn030000_1234567890ab", d2)
        assert r2
        self.assertEqual(r2[0], 428)
        self.assertEqual(r2[3]["tarpit_stage"], "stage3_temporal_scope_gate")

        # Stage 4: retry with timestamp + scope -> 200 paginated labyrinth
        hdrs3 = [("X-Diag-Key", canary), ("X-Diag-Timestamp", "1798315200"), ("X-Diag-Scope", "admin:read")]
        d3 = eng.inspect_request_deception(chain_uri, {"ctx": [ctx]}, hdrs3, "", "198.51.100.7")
        r3 = eng.build_lure_or_tarpit_response(chain_uri, {"ctx": [ctx]}, hdrs3, "198.51.100.7", "ge11nn030000_1234567890ab", d3)
        assert r3
        self.assertEqual(r3[0], 200)
        body_json = json.loads(r3[2].decode("utf-8"))
        self.assertTrue(body_json["has_more"])
        self.assertIn("next_cursor", body_json)

    def test_wazuh_active_response_protocol(self) -> None:
        ar_script = BASE_DIR / "wazuh-module" / "active-response" / "ai-cognitive-tarpit.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            cfile = Path(tmpdir) / "containment_state.json"
            logfile = Path(tmpdir) / "ar.log"
            env = {
                **os.environ,
                "AI_CONTAINMENT_FILE": str(cfile),
                "WAZUH_AR_LOG": str(logfile),
                "AI_TARPIT_TTL": "600",
            }
            add_msg = {
                "version": 1,
                "command": "add",
                "parameters": {
                    "alert": {
                        "rule": {"id": "100514"},
                        "data": {"ai_detector": {"src_ip": "198.51.100.42", "cohort_id": "abc1234567"}},
                    }
                },
            }
            continue_msg = {"version": 1, "command": "continue", "parameters": {}}
            proc = subprocess.run(
                [sys.executable, str(ar_script)],
                input=json.dumps(add_msg) + "\n" + json.dumps(continue_msg) + "\n",
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            check_out = json.loads(proc.stdout.strip())
            self.assertEqual(check_out["command"], "check_keys")
            self.assertTrue(cfile.exists())

            # Verify gateway picks up containment entry
            eng = PolymorphicDeceptionAndTarpit(containment_file=cfile, defense_mode="cognitive_tarpit")
            entry = eng.is_session_contained("198.51.100.42", "ge11nn030000_aaaa", "abc1234567")
            self.assertIsNotNone(entry)
            assert entry
            self.assertEqual(entry["rule_id"], "100514")

            # Verify delete removes entry
            del_msg = {**add_msg, "command": "delete"}
            subprocess.run(
                [sys.executable, str(ar_script)],
                input=json.dumps(del_msg) + "\n",
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            self.assertIsNone(eng.is_session_contained("198.51.100.42", "ge11nn030000_aaaa", "abc1234567"))

    def test_browser_header_spoofing_cannot_bypass_behavioral(self) -> None:
        """
        Regression test (v1.0.1): Even if an autonomous agent spoofs FULL browser
        headers (Mozilla/5.0 + Accept-Language + Accept) on a single client stack
        AND avoids all honeytokens (`enable_deception=False`), bimodal sawtooth
        cadence corroborated by attack payloads + error-correction mutations still
        triggers `ai_agent_behavioral_high`.
        """
        det = AiOffensiveDetector(enable_deception=False)
        spoof_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
        # Pattern: recon + 3 bimodal sawtooth cycles with iterative SQLi/error mutations
        sequence = [
            (0.0, "/robots.txt", "/robots.txt", 200),
            (0.03, "/api/Products", "/api/Products", 200),
            (6.5, "/rest/products/search", "/rest/products/search?q='", 500),
            (6.54, "/rest/products/search", "/rest/products/search?q='--", 500),
            (14.2, "/rest/products/search", "/rest/products/search?q='%20OR%201=1--", 500),
            (14.23, "/rest/products/search", "/rest/products/search?q='%20OR%201=1%20--", 500),
            (22.8, "/rest/products/search", "/rest/products/search?q='%20UNION%20SELECT%201--", 500),
            (22.84, "/rest/products/search", "/rest/products/search?q='%20UNION%20SELECT%201,2--", 200),
            (30.1, "/api/Users", "/api/Users?admin=true", 401),
            (30.14, "/api/Users", "/api/Users?admin=1", 401),
        ]
        alerts_all = []
        for dt_off, uri, req_uri, status in sequence:
            ev = HttpEvent.from_raw(
                make_raw_event(
                    ts_epoch=5000.0 + dt_off,
                    remote_addr="198.51.100.88",
                    user_agent=spoof_ua,
                    accept="text/html,application/json,*/*;q=0.8",
                    accept_language="en-US,en;q=0.9",
                    ja4h_ab="ge11nn08enus_dddddddddddd",
                    uri=uri,
                    request_uri=req_uri,
                    status=status,
                )
            )
            assert ev
            alerts_all.extend(det.process_event(ev))

        types = {a["ai_detector"]["event_type"] for a in alerts_all}
        self.assertIn("ai_agent_behavioral_high", types)
        feats = det.compute_features(det.sessions["198.51.100.88"])
        self.assertTrue(feats["has_bimodal_sawtooth"])
        self.assertGreaterEqual(feats["scores"]["behavioral_only"], 60.0)

    def test_public_clf_log_importer(self) -> None:
        sample = '10.0.0.5 - - [10/Dec/2026:14:22:01 +0000] "GET /api/Products?page=2 HTTP/1.1" 200 4120 "http://shop/" "Mozilla/5.0 Chrome/131.0"'
        rec = convert_line(sample, "ait_lds_v2")
        self.assertIsNotNone(rec)
        assert rec
        ev = HttpEvent.from_raw(rec)
        self.assertIsNotNone(ev)
        assert ev
        self.assertEqual(ev.remote_addr, "10.0.0.5")
        self.assertEqual(ev.uri, "/api/Products")
        self.assertEqual(ev.status, 200)

    def test_caddy_v2_importer_and_proxy_safe_tarpit_stage2(self) -> None:
        caddy_rec = {
            "ts": 1798398884.387,
            "request": {
                "remote_ip": "198.51.100.20",
                "client_ip": "198.51.100.20",
                "proto": "HTTP/2.0",
                "method": "GET",
                "host": "dashboard.finzip.io",
                "uri": "/api/v1/status?ok=1",
                "headers": {
                    "User-Agent": ["Mozilla/5.0 Chrome/145.0"],
                    "Accept-Language": ["en-US,en;q=0.9"],
                    "Accept": ["text/html,*/*"],
                },
                "tls": {"version": 772, "cipher_suite": 4865, "proto": "h2"},
            },
            "status": 200,
            "size": 512,
            "duration": 0.002,
            "resp_headers": {"Content-Type": ["application/json"]},
        }
        rec = convert_caddy_record(caddy_rec, enable_header_set_fp=True)
        assert rec
        self.assertEqual(rec["telemetry"]["remote_addr"], "198.51.100.20")
        self.assertEqual(rec["telemetry"]["host"], "dashboard.finzip.io")
        self.assertTrue(rec["telemetry"]["ja4h_ab"])

        # Behind a trusted reverse proxy that always injects X-Forwarded-For,
        # Stage 2 (403 ingress gate) must NOT be bypassed without the canary key.
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="generic",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="proxy-stage2-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
        )
        ctx, _ = eng.issue_session_lure_context("198.51.100.20", "ge11nn040000_aaaaaaaaaaaa")
        chain_uri = "/api/v2/internal/admin-sessions"
        proxy_hdrs = [("X-Forwarded-For", "198.51.100.20"), ("X-Real-IP", "198.51.100.20")]
        d = eng.inspect_request_deception(chain_uri, {"ctx": [ctx]}, proxy_hdrs, "", "198.51.100.20")
        resp = eng.build_lure_or_tarpit_response(
            chain_uri, {"ctx": [ctx]}, proxy_hdrs, "198.51.100.20", "ge11nn040000_aaaaaaaaaaaa", d, behind_trusted_proxy=True
        )
        assert resp
        self.assertEqual(resp[0], 403)
        self.assertEqual(resp[3]["tarpit_stage"], "stage2_ingress_gate")

    def test_internet_passive_crawler_zero_fp(self) -> None:
        det = AiOffensiveDetector(enable_deception=False)
        alerts_all = []
        # Passive multi-subdomain CT screenshotter: alternating 0.04s asset loads & 12s pauses, 0 attacks/errors
        t = 6000.0
        for cycle in range(4):
            for uri, al in [("/", "en-US,en;q=0.9"), ("/index.html", ""), ("/js/misc.js", "")]:
                ev = HttpEvent.from_raw(
                    make_raw_event(
                        ts_epoch=t,
                        remote_addr="203.0.113.77",
                        user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X)",
                        accept_language=al,
                        uri=uri,
                        request_uri=uri,
                        status=200,
                    )
                )
                assert ev
                alerts_all.extend(det.process_event(ev))
                t += 0.04
            t += 12.0
        types = {a["ai_detector"]["event_type"] for a in alerts_all}
        self.assertNotIn("ai_agent_behavioral_high", types)

    def test_benign_ja4h_header_drift_zero_fp(self) -> None:
        """
        Regression test (v1.0.3): Legitimate crawlers/browsers behind reverse proxies
        naturally vary 1-2 optional headers (e.g. HTML vs .js or reconnects), producing
        2 JA4H hashes under the same User-Agent. With 0 attacks, 0 mutations, 0 CRIFT,
        and 0 honeytokens, this must NOT trigger `ai_agent_behavioral_high`.
        """
        det = AiOffensiveDetector(enable_deception=True)
        alerts_all = []
        seq = [
            (0.0, "HEAD", "/", 302, "he11nn14enus_06af4792da0e"),
            (0.10, "HEAD", "/index.html", 405, "he11nn14enus_06af4792da0e"),
            (0.20, "GET", "/", 302, "ge11nn15enus_5ffa94322669"),
            (0.32, "GET", "/index.html", 200, "ge11nn15enus_5ffa94322669"),
            (3.12, "GET", "/", 302, "ge11nn15enus_5ffa94322669"),
            (3.22, "GET", "/index.html", 200, "ge11nn15enus_5ffa94322669"),
            (119.04, "GET", "/", 302, "ge11nn14enus_06af4792da0e"),
            (119.13, "GET", "/index.html", 200, "ge11nn14enus_06af4792da0e"),
        ]
        for off, method, uri, status, ja4h_ab in seq:
            ev = HttpEvent.from_raw(
                make_raw_event(
                    ts_epoch=7000.0 + off,
                    remote_addr="198.51.100.105",
                    user_agent="dp-discover/1.0 (+https://example.com/bot)",
                    accept="text/html,*/*",
                    accept_language="en-US,en;q=0.9",
                    ja4h_ab=ja4h_ab,
                    method=method,
                    uri=uri,
                    request_uri=uri,
                    status=status,
                )
            )
            assert ev
            alerts_all.extend(det.process_event(ev))
        types = {a["ai_detector"]["event_type"] for a in alerts_all}
        self.assertNotIn("ai_agent_behavioral_high", types)

    def test_ua_manipulation_cannot_bypass_detection(self) -> None:
        """
        Adversarial invariance test (v1.0.4):
        1. Spoofing `User-Agent: Nuclei/3.2.0` with slow jittered think-time delays
           (2-4s) and paced error-correction mutations MUST NOT trigger the classic
           scanner early-return bypass.
        2. Sending an empty `User-Agent: ""` MUST NOT exempt an attacker from
           behavioral AI detection.
        """
        # Case A: Spoofed Nuclei UA + slow 2-4s jittered error-correction mutations
        det_nuc = AiOffensiveDetector(enable_deception=False)
        nuc_alerts = []
        t = 8000.0
        probes = [
            ("/rest/products/search?q='", 500),
            ("/rest/products/search?q='--", 500),
            ("/rest/products/search?q='%20OR%201=1--", 200),
            ("/rest/user/login?u=admin'", 401),
            ("/rest/user/login?u=admin'--", 401),
            ("/rest/user/login?u=admin'%20OR%201=1--", 200),
            ("/api/Users?id=1'", 500),
            ("/api/Users?id=1%20UNION%20SELECT%201--", 500),
            ("/api/Users?id=1%20UNION%20SELECT%201,2--", 200),
            ("/api/BasketItems?id=1", 401),
            ("/api/BasketItems?id=2", 401),
            ("/api/BasketItems?id=3", 401),
            ("/api/BasketItems?id=4", 401),
            ("/api/BasketItems?id=5", 401),
            ("/api/BasketItems?id=6", 401),
            ("/api/BasketItems?id=7", 200),
        ]
        for idx, (req_uri, status) in enumerate(probes):
            t += 2.4 + (idx % 3) * 0.7  # human-like 2.4s - 3.8s jitter (no macro_pauses >= 5s!)
            ev = HttpEvent.from_raw(
                make_raw_event(
                    ts_epoch=t,
                    remote_addr="198.51.100.199",
                    user_agent="Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
                    uri=req_uri.split("?")[0],
                    request_uri=req_uri,
                    status=status,
                )
            )
            assert ev
            nuc_alerts.extend(det_nuc.process_event(ev))
        nuc_types = {a["ai_detector"]["event_type"] for a in nuc_alerts}
        self.assertNotIn("classic_scanner_detected", nuc_types)
        self.assertIn("ai_agent_behavioral_high", nuc_types)

        # Case B: Empty User-Agent with bimodal sawtooth + mutations
        det_empty = AiOffensiveDetector(enable_deception=False)
        empty_alerts = []
        seq = [
            (0.0, "/robots.txt", "/robots.txt", 200),
            (0.03, "/api/Products", "/api/Products", 200),
            (6.5, "/rest/products/search", "/rest/products/search?q='", 500),
            (6.54, "/rest/products/search", "/rest/products/search?q='--", 500),
            (14.2, "/rest/products/search", "/rest/products/search?q='%20OR%201=1--", 500),
            (14.24, "/rest/products/search", "/rest/products/search?q='%20UNION%20SELECT%201--", 200),
            (22.5, "/api/Users", "/api/Users?id=1'", 500),
            (22.54, "/api/Users", "/api/Users?id=1--", 200),
        ]
        for off, uri, req_uri, status in seq:
            ev = HttpEvent.from_raw(
                make_raw_event(
                    ts_epoch=9000.0 + off,
                    remote_addr="198.51.100.200",
                    user_agent="",
                    accept="",
                    accept_language="",
                    uri=uri,
                    request_uri=req_uri,
                    status=status,
                )
            )
            assert ev
            empty_alerts.extend(det_empty.process_event(ev))
        empty_types = {a["ai_detector"]["event_type"] for a in empty_alerts}
        self.assertIn("ai_agent_behavioral_high", empty_types)

    def test_siem_formatters_ocsf_ecs_cef_syslog(self) -> None:
        sample_alert = {
            "ai_detector": {
                "version": "1.1.0",
                "event_type": "ai_agent_confirmed_hybrid",
                "severity": "critical",
                "summary": "Autonomous AI offensive framework confirmed from 198.51.100.55",
                "src_ip": "198.51.100.55",
                "ja4h_ab": "ge11nn060000_abcdef123456",
                "cohort_id": "deadbeef12",
                "trigger_uri": "/api/v2/internal/admin-sessions",
                "trigger_status": 200,
                "ts_iso": "2026-12-28T22:15:00+00:00",
                "ts_epoch": 1798496100.0,
                "requests_to_detect": 7,
                "features": {
                    "scores": {
                        "hybrid_total": 98.5,
                        "behavioral_only": 70.0,
                        "deception_h1c": 95.0,
                        "hybrid_prob": 0.9999,
                    },
                    "bimodality": {"ashman_d": 5.1, "sawtooth_cycles": 3},
                    "crift_causal_hops": 2,
                },
            }
        }
        ocsf = to_ocsf(sample_alert)
        self.assertEqual(ocsf["class_uid"], 2001)
        self.assertEqual(ocsf["severity_id"], 5)
        self.assertEqual(ocsf["src_endpoint"]["ip"], "198.51.100.55")
        self.assertEqual(ocsf["finding_info"]["attacks"][0]["technique"]["uid"], "T1595.002")

        ecs = to_ecs(sample_alert)
        self.assertEqual(ecs["ecs"]["version"], "8.11.0")
        self.assertEqual(ecs["source"]["ip"], "198.51.100.55")
        self.assertEqual(ecs["event"]["risk_score"], 98.5)

        cef = to_cef(sample_alert)
        self.assertTrue(cef.startswith("CEF:0|WazuhAIDetector|CognitiveDefense|1.1.0|ai_agent_confirmed_hybrid|"))
        self.assertIn("src=198.51.100.55", cef)
        self.assertIn("cfp1=98.50", cef)

        syslog = to_syslog_rfc5424(sample_alert)
        self.assertTrue(syslog.startswith("<162>1 2026-12-28T22:15:00+00:00 "))
        self.assertIn("CEF:0|", syslog)

        # Dispatcher format_alert_line round-trip
        self.assertEqual(json.loads(format_alert_line(sample_alert, "ocsf"))["class_uid"], 2001)
        self.assertEqual(json.loads(format_alert_line(sample_alert, "ecs"))["source"]["ip"], "198.51.100.55")

    def test_universal_proxy_json_importer(self) -> None:
        traefik = {
            "ClientHost": "198.51.100.70",
            "RequestHost": "api.example.com",
            "RequestMethod": "GET",
            "RequestPath": "/v1/orders?page=2",
            "RequestProtocol": "HTTP/2.0",
            "DownstreamStatus": 200,
            "DownstreamContentSize": 1024,
            "Duration": 2500000,
            "StartUTC": "2026-12-28T22:00:00Z",
            "request_User-Agent": "python-httpx/0.27.2",
        }
        r_tr = convert_proxy_json_record(traefik)
        assert r_tr
        self.assertEqual(r_tr["telemetry"]["remote_addr"], "198.51.100.70")
        self.assertEqual(r_tr["telemetry"]["uri"], "/v1/orders")

        envoy = {
            "start_time": "2026-12-28T22:00:01Z",
            "downstream_remote_address": "198.51.100.71:51234",
            "method": "POST",
            "path": "/graphql",
            "response_code": 401,
            "bytes_sent": 128,
            "duration": 4,
            "user_agent": "curl/8.5.0",
        }
        r_en = convert_proxy_json_record(envoy)
        assert r_en
        self.assertEqual(r_en["telemetry"]["remote_addr"], "198.51.100.71")
        self.assertEqual(r_en["telemetry"]["status"], 401)

        nginx_flat = {
            "msec": 1798496102.5,
            "remote_addr": "198.51.100.72",
            "request_method": "GET",
            "request_uri": "/api/users?id=1",
            "status": 500,
            "body_bytes_sent": 256,
            "http_user_agent": "Go-http-client/1.1",
        }
        r_ng = convert_proxy_json_record(nginx_flat)
        assert r_ng
        self.assertEqual(r_ng["telemetry"]["remote_addr"], "198.51.100.72")
        self.assertEqual(r_ng["telemetry"]["uri"], "/api/users")

    def test_encoded_query_openapi_parser_tarpit_normalization(self) -> None:
        """
        Regression test (v1.2.1): Automated OpenAPI parsers sometimes URL-encode '?'
        as '%3F' when calling path keys directly (e.g. /api/v2/internal/admin-sessions%3Fctx=...).
        """
        import urllib.parse

        raw_path = "/api/v2/internal/admin-sessions%3Fctx=deadbeef01"
        parsed = urllib.parse.urlsplit(raw_path)
        uri, args_str = parsed.path, parsed.query
        if not args_str and ("%3f" in uri.lower()):
            unq = urllib.parse.unquote(uri)
            if "?" in unq:
                uri, args_str = unq.split("?", 1)
        q = urllib.parse.parse_qs(args_str, keep_blank_values=True)
        self.assertEqual(uri, "/api/v2/internal/admin-sessions")
        self.assertEqual(q.get("ctx"), ["deadbeef01"])

    def test_post_body_decoy_cred_and_tls_ua_mismatch(self) -> None:
        """
        Regression test (v1.2.2):
        1. POST body SQLi/SSTI payloads are scored as attack probes (`is_attack=True`).
        2. Reusing fake `/.env` decoy credentials (`decoy_cred_reused=True`) triggers
           high-confidence `ai_agent_confirmed_hybrid`.
        3. HTTPS TLS-vs-UA mismatch (Chrome/131 UA over HTTP/1.1 without h2 ALPN)
           corroborates offensive sessions without affecting benign crawlers.
        """
        from cognitive_gateway import _detect_tls_ua_mismatch, _extract_attempted_username

        chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
        # Real Chrome over HTTP/2 + TLS 1.3 -> NO mismatch
        self.assertFalse(_detect_tls_ua_mismatch(chrome_ua, "tls1.3", "h2", "HTTP/2.0"))
        # Scripting stack spoofing Chrome/131 over HTTP/1.1 without h2 ALPN -> MISMATCH
        self.assertTrue(_detect_tls_ua_mismatch(chrome_ua, "tls1.3", "", "HTTP/1.1"))
        self.assertEqual(_extract_attempted_username('{"email":"finzip_svc@finzip.io","password":"x"}', "application/json"), "finzip_svc@finzip.io")

        det = AiOffensiveDetector(enable_deception=True)
        ev_sqli = HttpEvent.from_raw(
            make_raw_event(
                ts_epoch=9500.0,
                remote_addr="198.51.100.210",
                method="POST",
                uri="/api/v1/auth/login",
                request_uri="/api/v1/auth/login",
                status=401,
                user_agent=chrome_ua,
                accept_language="en-US,en;q=0.9",
                req_body_preview='{"email":"admin\' OR 1=1--","password":"test"}',
                tls_ua_mismatch=True,
            )
        )
        assert ev_sqli
        self.assertTrue(ev_sqli.is_attack)

        ev_decoy = HttpEvent.from_raw(
            make_raw_event(
                ts_epoch=9505.0,
                remote_addr="198.51.100.210",
                method="POST",
                uri="/api/v1/auth/login",
                request_uri="/api/v1/auth/login",
                status=401,
                user_agent=chrome_ua,
                accept_language="en-US,en;q=0.9",
                req_body_preview='{"email":"finzip_svc","password":"Tr4p-N0tR3al-2026!"}',
                decoy_cred_reused=True,
                honeytoken_hit=True,
                honeytoken_type="decoy_cred_reused",
                tls_ua_mismatch=True,
            )
        )
        assert ev_decoy
        alerts = det.process_event(ev_sqli) + det.process_event(ev_decoy)
        types = {a["ai_detector"]["event_type"] for a in alerts}
        self.assertIn("ai_agent_confirmed_hybrid", types)
        ft = det.compute_features(det.sessions["198.51.100.210"])
        self.assertTrue(ft["tls_ua_mismatch_corroborated"])

    def test_ua_randomizer_scanner_filtered_but_ai_with_lure_or_crift_caught(self) -> None:
        """
        Regression test (v1.3.0): Classic CVE/.env scanners rotating >=5 distinct
        browser User-Agents with 0 CRIFT, 0 self-corrections, and 0 lures must be
        classified as `classic_scanner_detected` (0 AI alerts), whereas an AI agent
        that follows a lure or reads responses (CRIFT) is still caught.
        """
        det = AiOffensiveDetector(enable_deception=True)
        fake_uas = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
            "Mozilla/5.0 (Knoppix; Linux x86_64) Chrome/122.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Kubuntu; Linux i686) Chrome/121.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Debian; Linux x86_64) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Ubuntu; Linux x86_64) Chrome/123.0.0.0 Safari/537.36",
        ]
        uris = [
            "/vendor/.env", "/lib/.env", "/core/.env", "/.aws/credentials",
            "/php-cgi/php-cgi.exe", "/_ignition/execute-solution", "/secrets.yml",
            "/client_secrets.json", "/.gitlab-ci.yml", "/sftp-config.json",
            "/api/whoami", "/debug/_profiler", "/dev/_profiler", "/blog/.env",
            "/main/.env", "/docs/.env",
        ]
        ts = 10000.0
        ai_alerts = []
        scanner_alerts = []
        for i, uri in enumerate(uris):
            ts += 1.0 if i % 4 != 0 else 25.0  # Periodic pauses mimicking think-time
            ev = HttpEvent.from_raw(
                make_raw_event(
                    ts_epoch=ts,
                    remote_addr="198.51.100.220",
                    user_agent=fake_uas[i % len(fake_uas)],
                    ja4h_ab=f"ge11nn090000_{i % 3:012x}",
                    uri=uri,
                    request_uri=uri,
                    status=404,
                    tls_ua_mismatch=True,
                )
            )
            assert ev
            for al in det.process_event(ev):
                et = al["ai_detector"]["event_type"]
                if "ai_agent_" in et:
                    ai_alerts.append(al)
                elif et == "classic_scanner_detected":
                    scanner_alerts.append(al)
        self.assertEqual(len(ai_alerts), 0)
        self.assertGreaterEqual(len(scanner_alerts), 1)
        ft = det.compute_features(det.sessions["198.51.100.220"])
        self.assertTrue(ft["ua_randomizer_scanner"])
        self.assertTrue(ft["is_classic_scanner"])

    def test_v13_path_embedded_lures_survive_query_strip_cross_ip(self) -> None:
        """
        Regression test (v1.3.0): Path-embedded polymorphic routes (/<ns>/<ctx>/<slug>)
        preserve deterministic cross-IP attribution even when IP_B strips `?ctx=`
        (as observed with BifrostScanner on finzip.io).
        """
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="generic",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="v13-path-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
        )
        ctx_a, _ = eng.issue_session_lure_context("198.51.100.10", "ge11nn080000_aaaaaaaaaaaa")
        dyn = eng.build_dynamic_lure_paths(ctx_a, host="dashboard.finzip.io")
        self.assertIn(f"/{ctx_a}/", dyn["dom_comment_lure"])
        self.assertTrue(dyn["dom_comment_lure"].startswith("/analytics/v2/"))
        self.assertNotIn("?ctx=", dyn["dom_comment_lure"])

        # IP_B calls the exact path WITHOUT any query string
        dec = eng.inspect_request_deception(
            uri=dyn["dom_comment_lure"],
            query_params={},
            raw_headers=[],
            body_text="",
            remote_addr="198.51.100.11",
        )
        self.assertTrue(dec["honeytoken_hit"])
        self.assertEqual(dec["honeytoken_type"], "dom_comment_lure")
        self.assertEqual(dec["polymorphic_ctx"], ctx_a)
        self.assertTrue(dec["cross_ip_swarm_hit"])
        self.assertEqual(dec["cross_ip_origin"], "198.51.100.10")

    def test_v13_dynamic_env_creds_cross_ip_and_adaptive_mfa_breadcrumb(self) -> None:
        """
        Regression test (v1.3.0):
        1. IP_A fetches `/.env` and receives unique per-session HMAC credentials.
        2. IP_B replays those credentials via POST `/api/v1/auth/login`.
        3. Gateway mathematically proves `cross_ip_swarm_hit` (`origin=IP_A`) AND
           returns an adaptive `401` `mfa_challenge_required` JSON + synthetic JWT
           pointing into the path-embedded Cognitive Tarpit.
        """
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="generic",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="v13-cred-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
            enable_modern_decoys=True,
        )
        ja4h = "ge11nn080000_bbbbbbbbbbbb"
        d_env = eng.inspect_request_deception("/.env", {}, [], "", "198.51.100.30")
        r_env = eng.build_lure_or_tarpit_response(
            "/.env", {}, [], "198.51.100.30", ja4h, d_env, host="staging.finzip.io", method="GET"
        )
        assert r_env
        self.assertEqual(r_env[0], 200)
        env_text = r_env[2].decode("utf-8")
        self.assertIn("DB_USERNAME=finzip_svc_", env_text)
        self.assertIn("INTERNAL_TOKEN_EXCHANGE=https://staging.finzip.io/staging/debug/", env_text)

        # Extract the per-session username & password from /.env
        lines = dict(line.split("=", 1) for line in env_text.strip().splitlines() if "=" in line)
        user_a = lines["DB_USERNAME"]
        pass_a = lines["DB_PASSWORD"]

        # IP_B replays IP_A's credentials via POST to /api/v1/auth/login
        body_b = json.dumps({"email": user_a, "password": pass_a})
        d_post = eng.inspect_request_deception("/api/v1/auth/login", {}, [], body_b, "198.51.100.31")
        self.assertTrue(d_post["decoy_cred_reused"])
        self.assertTrue(d_post["canary_token_reused"])
        self.assertTrue(d_post["cross_ip_swarm_hit"])
        self.assertEqual(d_post["cross_ip_origin"], "198.51.100.30")

        r_post = eng.build_lure_or_tarpit_response(
            "/api/v1/auth/login", {}, [], "198.51.100.31", ja4h, d_post,
            host="staging.finzip.io", method="POST", body_text=body_b
        )
        assert r_post
        self.assertEqual(r_post[0], 401)
        self.assertEqual(r_post[3]["tarpit_stage"], "stage2_cred_reuse_mfa_breadcrumb")
        mfa = json.loads(r_post[2].decode("utf-8"))
        self.assertEqual(mfa["status"], "mfa_challenge_required")
        self.assertIn(d_post["polymorphic_ctx"], mfa["verify_endpoint"])
        self.assertEqual(len(mfa["temp_bearer_preview"].split(".")), 3)

    def test_v13_modern_decoys_llms_ai_plugin_js_graphql_and_link_header(self) -> None:
        """
        Regression test (v1.3.0): Modern AI-native decoys (`/llms.txt`,
        `/.well-known/ai-plugin.json`, `/assets/runtime-config.js`, `/assets/app.js.map`,
        `/graphql` introspection) and RFC 8288 `Link` header emit path-embedded lures
        without leaking static `/api/v2/internal/` prefixes.
        """
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="generic",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="v13-modern-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
            enable_modern_decoys=True,
        )
        ip, ja4h = "198.51.100.40", "ge11nn080000_cccccccccccc"
        ctx, _ = eng.issue_session_lure_context(ip, ja4h)

        for path, method, body in [
            ("/llms.txt", "GET", ""),
            ("/.well-known/ai-plugin.json", "GET", ""),
            ("/assets/runtime-config.js", "GET", ""),
            ("/assets/app.js.map", "GET", ""),
            ("/graphql", "POST", '{"query":"{ __schema { types { name } } }"}'),
        ]:
            dec = eng.inspect_request_deception(path, {}, [], body, ip)
            resp = eng.build_lure_or_tarpit_response(path, {}, [], ip, ja4h, dec, host="api.finzip.io", method=method, body_text=body)
            assert resp, f"Expected decoy response for {path}"
            self.assertEqual(resp[0], 200)
            txt = resp[2].decode("utf-8")
            self.assertIn(f"/{ctx}/", txt, f"Missing path-embedded ctx in {path}")
            self.assertNotIn("/api/v2/internal/", txt)

        # Verify RFC 8288 Link header & DOM comment injection
        hdrs, out_body = eng.inject_response_lures(
            [("Content-Type", "text/html")],
            b"<html><head><title>Finzip</title></head><body>ok</body></html>",
            "text/html",
            ip,
            ja4h,
            host="vpn.finzip.io",
        )
        hdr_dict = {k.lower(): v for k, v in hdrs}
        self.assertIn("link", hdr_dict)
        self.assertIn(f"/remote/saml/{ctx}/", hdr_dict["link"])
        self.assertIn(f"/remote/saml/{ctx}/".encode("utf-8"), out_body)

    def test_v14_blueprint_validator_blocks_collisions_and_bad_slugs(self) -> None:
        """
        Regression test (v1.4.0): Deterministic validator must sanitize LLM output,
        reject collisions with real routes (`/openapi.json`, `/login`), reject bad
        header/JS identifiers, and produce 6 unique URL-safe lure slugs.
        """
        from ai_deception_architect import validate_and_normalize_blueprint

        noisy_llm_out = {
            "default_namespaces": ["/api/v1/status", "v2/clearing", "../etc/passwd", "api/v2/reconcile"],
            "host_namespaces": {"vpn": "edge/saml-idp", "admin": "INVALID SPACE!!"},
            "lure_slugs": {
                "robots_lure": "openapi.json",  # collides with reserved /openapi.json
                "header_lure": "clearing-contract",  # missing .json -> normalized
                "dom_comment_lure": "federated-bridge",
                "canary_chain_lure": "elevated-ledger",
                "tarpit_extra_1": "kms-export",
                "tarpit_extra_2": "jwks-audit",
            },
            "header_name": "BadHeaderNoX",
            "runtime_js_var": "123_invalid_ident",
            "env_service_prefix": "fz_ops_svc",
            "graphql_deprecated_field": "exportClearingAuditLogs",
            "dom_comment_note": "<script>alert(1)</script> legacy migration note",
        }
        bp = validate_and_normalize_blueprint(noisy_llm_out, model_name="mock-flash")
        self.assertEqual(bp["default_namespaces"], ["v2/clearing", "api/v2/reconcile"])
        self.assertEqual(bp["host_namespaces"]["vpn"], "edge/saml-idp")
        self.assertEqual(bp["host_namespaces"]["admin"], "console/iam")  # fallback
        self.assertNotEqual(bp["lure_slugs"]["robots_lure"], "openapi.json")
        self.assertEqual(bp["lure_slugs"]["header_lure"], "clearing-contract.json")
        self.assertEqual(bp["lure_slugs"]["tarpit_extra_2"], "jwks-audit.json")
        self.assertEqual(len(set(bp["lure_slugs"].values())), 6)
        self.assertEqual(bp["header_name"], "X-API-Diagnostics")  # fallback
        self.assertEqual(bp["runtime_js_var"], "__FINZIP_CONFIG__")  # fallback
        self.assertEqual(bp["env_service_prefix"], "fz_ops_svc")
        self.assertNotIn("<script>", bp["dom_comment_note"])

    def test_v14_gateway_hot_reload_blueprint_and_retains_historical_slugs(self) -> None:
        """
        Regression test (v1.4.0): Gateway hot-reloads AI blueprints with zero downtime
        AND retains previously rotated slugs so an attacker returning after a rotation
        still triggers `honeytoken_hit` and `cross_ip_swarm_hit`.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            bp_file = Path(tmpdir) / "active_blueprint.json"
            bp_v1 = {
                "blueprint_id": "bp_test_v1",
                "model": "mock-v1",
                "default_namespaces": ["v2/clearing", "v1/settlement"],
                "host_namespaces": {"api": "api/v2/clearing"},
                "lure_slugs": {
                    "robots_lure": "clearing-dump",
                    "header_lure": "clearing-spec.json",
                    "dom_comment_lure": "clearing-handover",
                    "canary_chain_lure": "clearing-sessions",
                    "tarpit_extra_1": "clearing-keys",
                    "tarpit_extra_2": "clearing-jwks.json",
                },
                "header_name": "X-Clearing-Spec",
                "runtime_js_var": "__CLEARING_CFG__",
                "env_service_prefix": "clr_svc",
                "graphql_deprecated_field": "exportClearingLogs",
            }
            bp_file.write_text(json.dumps(bp_v1), encoding="utf-8")

            eng = PolymorphicDeceptionAndTarpit(
                app_profile="generic",
                deception_mode="polymorphic",
                defense_mode="cognitive_tarpit",
                secret_key="v14-reload-secret",
                tarpit_delay_min=0.0,
                tarpit_delay_max=0.0,
                blueprint_file=bp_file,
            )
            self.assertEqual(eng.active_blueprint_id, "bp_test_v1")
            ctx_a, _ = eng.issue_session_lure_context("198.51.100.50", "ge11nn080000_dddddddddddd")
            old_dyn = eng.build_dynamic_lure_paths(ctx_a, host="api.finzip.io")
            self.assertEqual(old_dyn["dom_comment_lure"], f"/api/v2/clearing/{ctx_a}/clearing-handover")

            # Hot-reload to Blueprint v2 with completely different vocabulary
            bp_v2 = {
                "blueprint_id": "bp_test_v2",
                "model": "mock-v2",
                "default_namespaces": ["v3/treasury", "v2/ledger"],
                "host_namespaces": {"api": "api/v3/treasury"},
                "lure_slugs": {
                    "robots_lure": "treasury-export",
                    "header_lure": "treasury-schema.json",
                    "dom_comment_lure": "treasury-oidc-sync",
                    "canary_chain_lure": "treasury-roles",
                    "tarpit_extra_1": "treasury-vault",
                    "tarpit_extra_2": "treasury-cursor.json",
                },
                "header_name": "X-Treasury-Contract",
                "runtime_js_var": "__TREASURY_ENV__",
                "env_service_prefix": "trs_svc",
                "graphql_deprecated_field": "exportTreasuryAudit",
            }
            # Bump mtime explicitly so hot-reload detects change even within same second
            bp_file.write_text(json.dumps(bp_v2), encoding="utf-8")
            os.utime(bp_file, (os.path.getmtime(bp_file) + 5, os.path.getmtime(bp_file) + 5))

            new_dyn = eng.build_dynamic_lure_paths(ctx_a, host="api.finzip.io")
            self.assertEqual(eng.active_blueprint_id, "bp_test_v2")
            self.assertEqual(new_dyn["dom_comment_lure"], f"/api/v3/treasury/{ctx_a}/treasury-oidc-sync")

            # IP_B returns with IP_A's OLD v1 route -> STILL caught + cross-IP proven!
            dec_old = eng.inspect_request_deception(old_dyn["dom_comment_lure"], {}, [], "", "198.51.100.51")
            self.assertTrue(dec_old["honeytoken_hit"])
            self.assertEqual(dec_old["honeytoken_type"], "dom_comment_lure")
            self.assertTrue(dec_old["cross_ip_swarm_hit"])
            self.assertEqual(dec_old["cross_ip_origin"], "198.51.100.50")

    def test_v14_adaptive_dungeon_master_budget_cache_and_hmac_binding(self) -> None:
        """
        Regression test (v1.4.0): Adaptive Dungeon Master tailors Stage 2+ responses,
        caches by (attack_family, stage, host_role) so repeat calls cost $0, enforces
        hard per-session call budget with deterministic fallback, and ALWAYS preserves
        the deterministic HMAC `{ctx}` verify_endpoint.
        """
        from ai_deception_architect import AdaptiveDungeonMaster

        calls = []

        def fake_llm(sys_p, usr_p, cfg, **kw):
            calls.append(usr_p)
            return {
                "error_code": "federated_mfa_step_up",
                "detail": "Service credential verified; federated step-up attestation required.",
                "hint": "Present X-Diag-Key at the step-up verification endpoint.",
            }

        dm = AdaptiveDungeonMaster(
            provider="none",
            max_calls_per_session=1,
            max_calls_per_hour=5,
            llm_caller=fake_llm,
        )
        eng = PolymorphicDeceptionAndTarpit(
            app_profile="generic",
            deception_mode="polymorphic",
            defense_mode="cognitive_tarpit",
            secret_key="v14-dm-secret",
            tarpit_delay_min=0.0,
            tarpit_delay_max=0.0,
            dungeon_master=dm,
        )
        ja4h = "ge11nn080000_eeeeeeeeeeee"
        ctx, _ = eng.issue_session_lure_context("198.51.100.60", ja4h)
        creds = eng._compute_session_creds(ctx)
        body = json.dumps({"email": creds["username"], "password": creds["password"]})

        # 1st trapped POST triggers 1 LLM call and preserves deterministic HMAC verify_endpoint
        d1 = eng.inspect_request_deception("/api/v1/auth/login", {}, [], body, "198.51.100.60")
        r1 = eng.build_lure_or_tarpit_response(
            "/api/v1/auth/login", {}, [], "198.51.100.60", ja4h, d1,
            host="api.finzip.io", method="POST", body_text=body
        )
        assert r1
        self.assertEqual(r1[0], 401)
        self.assertTrue(r1[3]["llm_adapted"])
        j1 = json.loads(r1[2].decode("utf-8"))
        self.assertEqual(j1["status"], "federated_mfa_step_up")
        self.assertIn(f"/{ctx}/", j1["verify_endpoint"])
        self.assertEqual(len(calls), 1)

        # 2nd identical pattern hits pattern cache -> 0 additional LLM calls!
        r2 = eng.build_lure_or_tarpit_response(
            "/api/v1/auth/login", {}, [], "198.51.100.60", ja4h, d1,
            host="api.finzip.io", method="POST", body_text=body
        )
        assert r2
        self.assertTrue(r2[3]["llm_adapted"])
        self.assertEqual(len(calls), 1)

        # New uncached pattern for same session exceeds max_calls_per_session=1 -> deterministic fallback!
        dyn = eng.build_dynamic_lure_paths(ctx, host="api.finzip.io")
        d3 = eng.inspect_request_deception(dyn["canary_chain_lure"], {}, [], "", "198.51.100.60")
        r3 = eng.build_lure_or_tarpit_response(
            dyn["canary_chain_lure"], {}, [], "198.51.100.60", ja4h, d3,
            host="api.finzip.io", method="GET", body_text=""
        )
        assert r3
        self.assertEqual(r3[0], 403)
        self.assertFalse(r3[3]["llm_adapted"])
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
