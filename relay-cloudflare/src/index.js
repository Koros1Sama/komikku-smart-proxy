/**
 * Korotomi Stateless 2-Hop Image Relay (Cloudflare Worker)
 * Zero-RAM streaming pass-through that forwards legitimate Referer/Origin/Chrome UA
 * so free image compressors (wsrv.nl, WordPress Photon) can compress hotlink-protected
 * and OpenDNS-filtered manga CDNs without Render.
 *
 * Path-encoded protocol (compatible with BOTH wsrv.nl AND WordPress Photon i0.wp.com):
 *   GET /v1/<b64url(referer) | "-">/<b64url(targetUrl)>.jpg
 *   GET /health
 */

const DEFAULT_UA =
  'Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36';
const MAX_CONTENT_LENGTH = 30 * 1024 * 1024; // 30 MB
const FETCH_TIMEOUT_MS = 14_000;

function decodeBase64Url(input) {
  if (!input || input === '-') return '';
  let b64 = input.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder('utf-8').decode(bytes);
}

function isBlockedHostname(hostname) {
  const h = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.home.arpa') ||
    h === 'wsrv.nl' ||
    h === 'images.weserv.nl' ||
    h.endsWith('.workers.dev') ||
    h.endsWith('.vercel.app') ||
    h.endsWith('.wp.com')
  ) {
    return true;
  }
  // IPv4 private / loopback / link-local / CGNAT
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return true;
    }
  }
  // IPv6 loopback / unique local / link-local
  if (h.includes(':')) {
    if (h === '::1' || h === '::' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80')) {
      return true;
    }
  }
  return false;
}

function parseSafeHttpUrl(raw) {
  if (!raw || typeof raw !== 'string' || raw.length > 4096) return null;
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (isBlockedHostname(u.hostname)) return null;
    return u;
  } catch {
    return null;
  }
}

function parseRelayTarget(url) {
  const p = url.pathname;
  // Path-encoded format: /v1/<b64ref>/<b64url>[.ext]
  if (p.startsWith('/v1/')) {
    const rest = p.slice(4);
    const slashIdx = rest.indexOf('/');
    if (slashIdx <= 0) return null;
    const refSeg = rest.slice(0, slashIdx);
    let urlSeg = rest.slice(slashIdx + 1);
    const dotIdx = urlSeg.lastIndexOf('.');
    if (dotIdx > 0) urlSeg = urlSeg.slice(0, dotIdx);
    try {
      const targetRaw = decodeBase64Url(urlSeg);
      const refRaw = decodeBase64Url(refSeg);
      return { targetRaw, refRaw };
    } catch {
      return null;
    }
  }
  // Fallback query format: /r?u=<url>&ref=<referer>
  if (p === '/r') {
    return {
      targetRaw: url.searchParams.get('u') || '',
      refRaw: url.searchParams.get('ref') || '',
    };
  }
  return null;
}

export default {
  async fetch(request) {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    const reqUrl = new URL(request.url);
    if (reqUrl.pathname === '/' || reqUrl.pathname === '/health') {
      return new Response(
        JSON.stringify({
          status: 'ok',
          service: 'korotomi-image-relay',
          platform: 'cloudflare-workers',
          version: '1.0.0',
          protocol: '/v1/<b64url(referer)|->/<b64url(imageUrl)>.jpg',
        }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
          },
        },
      );
    }

    const parsed = parseRelayTarget(reqUrl);
    if (!parsed) {
      return new Response('Invalid relay path', { status: 400 });
    }

    const targetUrl = parseSafeHttpUrl(parsed.targetRaw);
    if (!targetUrl) {
      return new Response('Invalid or disallowed target URL', { status: 400 });
    }

    const refUrl = parseSafeHttpUrl(parsed.refRaw);
    const upstreamHeaders = new Headers({
      'User-Agent': DEFAULT_UA,
      Accept: 'image/avif,image/webp,image/apng,image/jpeg,image/png,image/*;q=0.8',
      'Accept-Language': 'ar,en-US;q=0.9,en;q=0.8',
    });
    if (refUrl) {
      upstreamHeaders.set('Referer', refUrl.toString());
      upstreamHeaders.set('Origin', refUrl.origin);
    } else {
      upstreamHeaders.set('Referer', `${targetUrl.origin}/`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const upstream = await fetch(targetUrl.toString(), {
        method: request.method,
        headers: upstreamHeaders,
        redirect: 'follow',
        signal: controller.signal,
        cf: { cacheEverything: true, cacheTtl: 86400 },
      });

      if (!upstream.ok) {
        return new Response(`Upstream HTTP ${upstream.status}`, {
          status: upstream.status === 404 ? 404 : 502,
          headers: { 'cache-control': 'no-store', 'x-upstream-status': String(upstream.status) },
        });
      }

      const contentType = (upstream.headers.get('content-type') || '').toLowerCase();
      const isImage =
        contentType.startsWith('image/') ||
        contentType === 'application/octet-stream' ||
        contentType === 'binary/octet-stream' ||
        contentType === '';
      if (!isImage || contentType.includes('svg') || contentType.includes('html')) {
        return new Response(`Rejected non-image content-type: ${contentType}`, { status: 415 });
      }

      const contentLength = Number(upstream.headers.get('content-length') || '0');
      if (contentLength > MAX_CONTENT_LENGTH) {
        return new Response('Image too large', { status: 413 });
      }

      const respHeaders = new Headers({
        'content-type': contentType.startsWith('image/') ? contentType : 'image/jpeg',
        'cache-control': 'public, max-age=86400, s-maxage=86400',
        'x-content-type-options': 'nosniff',
        'x-korotomi-relay': 'cloudflare',
      });
      if (contentLength > 0) {
        respHeaders.set('content-length', String(contentLength));
      }

      return new Response(request.method === 'HEAD' ? null : upstream.body, {
        status: 200,
        headers: respHeaders,
      });
    } catch (err) {
      const isAbort = err && err.name === 'AbortError';
      return new Response(isAbort ? 'Upstream timeout' : 'Upstream fetch error', {
        status: isAbort ? 504 : 502,
        headers: { 'cache-control': 'no-store' },
      });
    } finally {
      clearTimeout(timer);
    }
  },
};
