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
const MAX_REDIRECTS = 4;

function decodeBase64Url(input) {
  if (!input || input === '-') return '';
  let b64 = input.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder('utf-8').decode(bytes);
}

function isPrivateIpv4Octets(a, b) {
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

export function isBlockedHostname(hostname) {
  const h = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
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

  // IPv4 dotted decimal
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const octets = [Number(ipv4[1]), Number(ipv4[2]), Number(ipv4[3]), Number(ipv4[4])];
    if (octets.some((o) => o > 255)) return true;
    if (isPrivateIpv4Octets(octets[0], octets[1])) return true;
  }

  // IPv6 loopback / unspecified / unique-local / link-local / multicast / IPv4-mapped
  if (h.includes(':')) {
    if (
      h === '::1' ||
      h === '::' ||
      /^0*:0*:0*:0*:0*:0*:0*:[01]$/.test(h) ||
      h.startsWith('fc') ||
      h.startsWith('fd') ||
      /^fe[89ab]/.test(h) ||
      h.startsWith('ff')
    ) {
      return true;
    }
    // IPv4-mapped IPv6 dotted form: ::ffff:127.0.0.1
    const v4MappedDotted = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (v4MappedDotted) {
      const a = Number(v4MappedDotted[1]);
      const b = Number(v4MappedDotted[2]);
      if (isPrivateIpv4Octets(a, b)) return true;
    }
    // WHATWG URL normalized hex IPv4-mapped IPv6: ::ffff:7f00:1 or 0:0:0:0:0:ffff:7f00:1
    const v4MappedHex = /^(?:::ffff:|(?:0+:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
    if (v4MappedHex) {
      const hi = parseInt(v4MappedHex[1], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      if (isPrivateIpv4Octets(a, b)) return true;
    }
    // Block 6to4 (2002::/16) and NAT64 well-known prefix (64:ff9b::/96) to prevent SSRF bypasses
    if (h.startsWith('2002:') || h.startsWith('64:ff9b:')) {
      return true;
    }
  }
  return false;
}

export function parseSafeHttpUrl(raw) {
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

function cancelBodyQuietly(res) {
  try {
    if (res && res.body && typeof res.body.cancel === 'function') {
      res.body.cancel().catch(() => {});
    }
  } catch {
    // ignore
  }
}

export async function fetchWithSafeRedirects(initialUrl, method, headers, signal, fetchFn = fetch, cfOpts = null) {
  let currentUrl = initialUrl;
  let currentHeaders = new Headers(headers);

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const fetchOpts = {
      method,
      headers: currentHeaders,
      redirect: 'manual',
      signal,
    };
    if (cfOpts) fetchOpts.cf = cfOpts;

    const res = await fetchFn(currentUrl.toString(), fetchOpts);
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      cancelBodyQuietly(res);
      if (!location || hop === MAX_REDIRECTS) {
        return { errorResponse: new Response('Too many or invalid redirects', { status: 502, headers: { 'cache-control': 'no-store' } }) };
      }
      let resolved;
      try {
        resolved = new URL(location, currentUrl).toString();
      } catch {
        return { errorResponse: new Response('Malformed redirect URL', { status: 502, headers: { 'cache-control': 'no-store' } }) };
      }
      const nextSafe = parseSafeHttpUrl(resolved);
      if (!nextSafe) {
        return { errorResponse: new Response('Disallowed redirect target', { status: 403, headers: { 'cache-control': 'no-store' } }) };
      }
      if (nextSafe.origin !== currentUrl.origin) {
        currentHeaders = new Headers(currentHeaders);
        currentHeaders.delete('Origin');
        currentHeaders.set('Referer', `${nextSafe.origin}/`);
      }
      currentUrl = nextSafe;
      continue;
    }
    return { response: res };
  }
  return { errorResponse: new Response('Too many redirects', { status: 502, headers: { 'cache-control': 'no-store' } }) };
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
          version: '1.1.0',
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
      const result = await fetchWithSafeRedirects(
        targetUrl,
        request.method,
        upstreamHeaders,
        controller.signal,
        fetch,
        { cacheEverything: true, cacheTtlByStatus: { '200-200': 86400, '400-599': 0 } },
      );
      if (result.errorResponse) return result.errorResponse;
      const upstream = result.response;

      if (upstream.status !== 200) {
        cancelBodyQuietly(upstream);
        return new Response(`Upstream HTTP ${upstream.status}`, {
          status: upstream.status === 404 ? 404 : 502,
          headers: { 'cache-control': 'no-store', 'x-upstream-status': String(upstream.status) },
        });
      }

      const rawContentType = upstream.headers.get('content-type') || '';
      const contentType = rawContentType.split(';')[0].trim().toLowerCase();
      const isImage =
        contentType.startsWith('image/') ||
        contentType === 'application/octet-stream' ||
        contentType === 'binary/octet-stream' ||
        contentType === '';
      if (!isImage || contentType.includes('svg') || contentType.includes('html')) {
        cancelBodyQuietly(upstream);
        return new Response(`Rejected non-image content-type: ${contentType}`, {
          status: 415,
          headers: { 'cache-control': 'no-store' },
        });
      }

      const contentLength = Number(upstream.headers.get('content-length') || '0');
      if (contentLength > MAX_CONTENT_LENGTH) {
        cancelBodyQuietly(upstream);
        return new Response('Image too large', { status: 413, headers: { 'cache-control': 'no-store' } });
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

      if (request.method === 'HEAD') {
        cancelBodyQuietly(upstream);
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
