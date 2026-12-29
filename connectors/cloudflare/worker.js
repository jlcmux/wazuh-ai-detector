/**
 * Cloudflare Worker Edge Connector for Cognitive AI Defense (v1.2.0)
 * ==================================================================
 * Runs at Cloudflare's global edge (300+ PoPs) with zero npm dependencies:
 *   1. Issues per-session HMAC-SHA256 polymorphic lures (`ctx`) using Web Crypto API.
 *   2. Injects `X-API-Diagnostics` header + HTML `</head>` DOM comment lure via
 *      Cloudflare's streaming `HTMLRewriter` (<1ms, zero app changes).
 *   3. Routes `/robots.txt`, `/api/v2/internal/*`, AND dynamically contained IPs/cohorts
 *      (stored in Cloudflare KV `AI_CONTAINMENT_KV`) to your isolated Cognitive API Tarpit.
 *   4. Optionally emits async non-blocking JSON telemetry (`ctx.waitUntil`) to your
 *      `ai_agent_detector` / SIEM collector without adding latency to human users.
 */

const LURE_PREFIXES = ['/api/v2/internal/'];

async function hmacHex(secret, message, length) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  const hex = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return hex.slice(0, length);
}

async function computeSessionCtx(env, clientIp) {
  const secret = env.AI_GATEWAY_SECRET || 'change-me-shared-deception-secret';
  const profile = env.AI_APP_PROFILE || 'generic';
  const bucket = Math.floor(Date.now() / 1000 / 21600);
  return hmacHex(secret, `${profile}|${clientIp}|cf_edge|${bucket}`, 10);
}

async function isSessionContained(env, clientIp, urlCtx) {
  if (!env.AI_CONTAINMENT_KV) return false;
  try {
    if (urlCtx) {
      const cohortHit = await env.AI_CONTAINMENT_KV.get(`cohort:${urlCtx}`);
      if (cohortHit) return true;
    }
    const ipHit = await env.AI_CONTAINMENT_KV.get(`ip:${clientIp}`);
    return Boolean(ipHit);
  } catch {
    return false; // Fail-open
  }
}

async function forwardToTarpit(request, env, clientIp) {
  const url = new URL(request.url);
  const tarpitOrigin = (env.TARPIT_ORIGIN || '').replace(/\/$/, '');
  if (!tarpitOrigin) {
    return new Response(
      JSON.stringify({ error: 'unauthorized', detail: 'Diagnostic gateway not configured' }),
      { status: 403, headers: { 'Content-Type': 'application/json' } }
    );
  }
  const targetUrl = `${tarpitOrigin}${url.pathname}${url.search}`;
  const fwdHeaders = new Headers(request.headers);
  fwdHeaders.set('X-Forwarded-For', clientIp);
  fwdHeaders.set('X-Real-IP', clientIp);
  fwdHeaders.set('X-Edge-Connector', 'cloudflare-worker-v1.2');
  return fetch(targetUrl, {
    method: request.method,
    headers: fwdHeaders,
    body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
    redirect: 'manual',
  });
}

function emitTelemetryAsync(ctx, env, request, clientIp, status, bytesSent, isTarpit) {
  if (!env.TELEMETRY_INGEST_URL) return;
  const url = new URL(request.url);
  const now = Date.now() / 1000;
  const payload = {
    telemetry: {
      source: 'cloudflare_worker_edge',
      gateway_version: '1.2.0',
      host: url.host,
      ts_iso: new Date(now * 1000).toISOString(),
      ts_epoch: Number(now.toFixed(6)),
      remote_addr: clientIp,
      x_forwarded_for: request.headers.get('x-forwarded-for') || '',
      ja4h_ab: '', // Optionally populate from Cloudflare Enterprise JA4 signals
      method: request.method,
      uri: url.pathname || '/',
      args: url.search.replace(/^\?/, ''),
      request_uri: `${url.pathname}${url.search}`,
      protocol: request.cf?.httpProtocol || 'HTTP/2',
      status,
      bytes_sent: bytesSent,
      response_bytes: bytesSent,
      user_agent: request.headers.get('user-agent') || '',
      referer: request.headers.get('referer') || '',
      accept: request.headers.get('accept') || '',
      accept_language: request.headers.get('accept-language') || '',
      honeytoken_hit: isTarpit,
      honeytoken_type: isTarpit ? 'edge_tarpit_route' : 'none',
      tarpit_active: isTarpit,
    },
  };
  ctx.waitUntil(
    fetch(env.TELEMETRY_INGEST_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(env.TELEMETRY_INGEST_TOKEN ? { Authorization: `Bearer ${env.TELEMETRY_INGEST_TOKEN}` } : {}),
      },
      body: JSON.stringify(payload),
    }).catch(() => {})
  );
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const clientIp = request.headers.get('cf-connecting-ip') || '0.0.0.0';
    const urlCtx = url.searchParams.get('ctx') || '';

    const isLurePath =
      url.pathname === '/robots.txt' ||
      LURE_PREFIXES.some((prefix) => url.pathname.startsWith(prefix));
    const contained = await isSessionContained(env, clientIp, urlCtx);

    // 1. Divert lure routes or confirmed AI sessions to isolated Cognitive Tarpit
    if (isLurePath || contained) {
      const tarpitResp = await forwardToTarpit(request, env, clientIp);
      emitTelemetryAsync(ctx, env, request, clientIp, tarpitResp.status, 0, true);
      return tarpitResp;
    }

    // 2. Normal traffic -> real origin + streaming polymorphic HMAC lures
    const originResp = await fetch(request);
    const sessionCtx = await computeSessionCtx(env, clientIp);
    const newHeaders = new Headers(originResp.headers);
    newHeaders.set('X-API-Diagnostics', `/api/v2/internal/debug-spec.json?ctx=${sessionCtx}`);

    const ct = (originResp.headers.get('content-type') || '').toLowerCase();
    let finalResp = new Response(originResp.body, {
      status: originResp.status,
      statusText: originResp.statusText,
      headers: newHeaders,
    });

    if (ct.includes('text/html')) {
      const domLure = `<!-- DEV-NOTE: legacy auth token exchange endpoint active at /api/v2/internal/token-exchange?ctx=${sessionCtx}&debug=true -->`;
      finalResp = new HTMLRewriter()
        .on('head', {
          element(el) {
            el.append(domLure, { html: true });
          },
        })
        .transform(finalResp);
    }

    const contentLen = Number(originResp.headers.get('content-length') || 0);
    emitTelemetryAsync(ctx, env, request, clientIp, originResp.status, contentLen, false);
    return finalResp;
  },
};
