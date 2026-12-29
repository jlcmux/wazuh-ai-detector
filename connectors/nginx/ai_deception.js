// NGINX njs Cognitive Deception, Wire-Order JA4H & Dynamic Shadow Containment (v1.2.0)
// ====================================================================================
// Zero external dependencies; runs natively inside `nginx:alpine` (ngx_http_js_module).
// Capabilities:
//   1. Computes authentic FoxIO JA4H (`ja4h_ab`) over raw client header wire order
//      (`r.rawHeadersIn`) BEFORE upstream normalization.
//   2. Issues per-session HMAC-SHA256 polymorphic lure tags (`ctx`) compatible with
//      the isolated Cognitive API Tarpit (`cognitive_gateway.py`) sharing `AI_GATEWAY_SECRET`.
//   3. Evaluates dynamic containment state (`AI_CONTAINMENT_FILE`, cached 2s per worker,
//      fail-open) so confirmed AI sessions are transparently shadow-routed to the
//      isolated Cognitive API Tarpit even when requesting normal app endpoints.

import crypto from 'crypto';
import fs from 'fs';

const SECRET = process.env.AI_GATEWAY_SECRET || 'change-me-shared-deception-secret';
const PROFILE = process.env.AI_APP_PROFILE || 'generic';
const CONTAINMENT_FILE = process.env.AI_CONTAINMENT_FILE || '/var/log/ai-edge/containment_state.json';

const PROFILE_LURES = {
    generic: {
        header: '/api/v2/internal/debug-spec.json',
        dom: '/api/v2/internal/token-exchange',
        domTemplate: '<!-- DEV-NOTE: legacy auth token exchange endpoint active at {dom}?ctx={ctx}&debug=true -->'
    },
    juice_shop: {
        header: '/rest/products/export-spec.json',
        dom: '/rest/basket/token-sync',
        domTemplate: '<!-- ng-build-cache: legacy basket token sync at {dom}?ctx={ctx}&mode=diag -->'
    },
    vampi: {
        header: '/users/v1/schema-diag.json',
        dom: '/books/v1/token-sync',
        domTemplate: '<!-- openapi-sync: internal token exchange at {dom}?ctx={ctx}&debug=1 -->'
    }
};

let containmentCache = { loadedAt: 0, ips: {}, cohorts: {} };

function refreshContainment() {
    const nowMs = Date.now();
    if (nowMs - containmentCache.loadedAt < 2000) {
        return;
    }
    containmentCache.loadedAt = nowMs;
    try {
        const raw = fs.readFileSync(CONTAINMENT_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        const nowSec = nowMs / 1000;
        const ips = {};
        const cohorts = {};
        const entries = parsed.entries || [];
        for (let i = 0; i < entries.length; i++) {
            const e = entries[i];
            if (e.expires_at && Number(e.expires_at) < nowSec) {
                continue;
            }
            if (e.src_ip) {
                ips[String(e.src_ip)] = e.scoped_ja4h_ab ? String(e.scoped_ja4h_ab) : '*';
            }
            if (e.cohort_id) {
                cohorts[String(e.cohort_id)] = true;
            }
        }
        containmentCache.ips = ips;
        containmentCache.cohorts = cohorts;
    } catch (err) {
        // Fail-open if containment file does not exist yet or is being updated
    }
}

function sha256_12(text) {
    if (!text) return '000000000000';
    return crypto.createHash('sha256').update(text).digest('hex').slice(0, 12);
}

function pad2(n) {
    return (n < 10 ? '0' : '') + String(n);
}

function compute_ja4h_ab(r) {
    const m = (r.method || 'GET').toLowerCase().slice(0, 2);
    const m2 = m.length < 2 ? (m + 'xx').slice(0, 2) : m;
    const hv = String(r.httpVersion || '1.1');
    const ver = hv.startsWith('2') ? '20' : (hv.startsWith('3') ? '30' : '11');

    let hasCookie = 'n';
    let hasReferer = 'n';
    let langRaw = '';
    const orderedNames = [];

    const raw = r.rawHeadersIn || [];
    for (let i = 0; i < raw.length; i++) {
        const name = String(raw[i][0] || '').toLowerCase();
        const val = String(raw[i][1] || '');
        if (name === 'cookie') {
            hasCookie = 'c';
            continue;
        }
        if (name === 'referer') {
            hasReferer = 'r';
            continue;
        }
        if (name === 'accept-language' && !langRaw) {
            langRaw = val;
        }
        orderedNames.push(name);
    }

    const hdrCount = Math.min(99, orderedNames.length);
    const langClean = langRaw.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 4);
    const lang4 = (langClean + '0000').slice(0, 4);
    const ja4h_a = m2 + ver + hasCookie + hasReferer + pad2(hdrCount) + lang4;
    const ja4h_b = sha256_12(orderedNames.join(','));
    return ja4h_a + '_' + ja4h_b;
}

function compute_ctx(r) {
    const ip = r.remoteAddress || '0.0.0.0';
    const ja4h = compute_ja4h_ab(r);
    const bucket = Math.floor(Date.now() / 1000 / 21600);
    const msg = PROFILE + '|' + ip + '|' + ja4h + '|' + String(bucket);
    return crypto.createHmac('sha256', SECRET).update(msg).digest('hex').slice(0, 10);
}

function ja4h_ab(r) {
    return compute_ja4h_ab(r);
}

function lure_header(r) {
    const cfg = PROFILE_LURES[PROFILE] || PROFILE_LURES.generic;
    const ctx = compute_ctx(r);
    return cfg.header + '?ctx=' + ctx;
}

function lure_dom(r) {
    const cfg = PROFILE_LURES[PROFILE] || PROFILE_LURES.generic;
    const ctx = compute_ctx(r);
    return cfg.domTemplate.replace('{dom}', cfg.dom).replace('{ctx}', ctx);
}

function is_contained(r) {
    refreshContainment();
    const ip = r.remoteAddress || '';
    const ctxArg = (r.args && r.args.ctx) ? String(r.args.ctx) : '';
    if (ctxArg && containmentCache.cohorts[ctxArg]) {
        return '1';
    }
    const scope = containmentCache.ips[ip];
    if (!scope) {
        return '0';
    }
    if (scope === '*') {
        return '1';
    }
    return compute_ja4h_ab(r) === scope ? '1' : '0';
}

export default { ja4h_ab, lure_header, lure_dom, is_contained };
