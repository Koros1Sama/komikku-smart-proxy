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

import {
  FETCH_TIMEOUT_MS,
  MAX_CONTENT_LENGTH,
  buildUpstreamHeaders,
  cancelBodyQuietly,
  decodeBase64Url,
  detectRasterMagic,
  fetchWithSafeRedirects,
  isBlockedHostname,
  parseSafeHttpUrl,
  sniffAndCapImageStream,
} from './_core.js';

export {
  isBlockedHostname,
  parseSafeHttpUrl,
  fetchWithSafeRedirects,
  detectRasterMagic,
  sniffAndCapImageStream,
};

function parseRelayTarget(url) {
  const p = url.pathname;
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
  if (p === '/r') {
    return {
      targetRaw: url.searchParams.get('u') || '',
      refRaw: url.searchParams.get('ref') || '',
    };
  }
  return null;
}

export const DEFAULT_RENDER_PROXY_URL = 'https://komikku-smart-proxy.onrender.com';
const KEEPALIVE_TIMEOUT_MS = 25000;

export async function pingRenderHealth(env = {}, fetchImpl = fetch) {
  const rawBase = String(env?.RENDER_PROXY_URL || DEFAULT_RENDER_PROXY_URL).trim().replace(/\/+$/, '');
  const healthUrl = parseSafeHttpUrl(`${rawBase}/health`);
  if (!healthUrl || healthUrl.protocol !== 'https:') {
    return { ok: false, status: 0 };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), KEEPALIVE_TIMEOUT_MS);
  try {
    const resp = await fetchImpl(healthUrl.toString(), {
      method: 'GET',
      headers: {
        'user-agent': 'Korotomi-KeepAlive/1.0',
        accept: 'application/json',
        'cache-control': 'no-cache',
      },
      redirect: 'follow',
      signal: controller.signal,
    });
    cancelBodyQuietly(resp);
    return { ok: resp.status >= 200 && resp.status < 400, status: resp.status };
  } catch {
    return { ok: false, status: 0 };
  } finally {
    clearTimeout(timer);
  }
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(pingRenderHealth(env));
  },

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
          version: '1.2.0',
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
    const upstreamHeaders = buildUpstreamHeaders(targetUrl, refUrl);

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
      const isCandidateImage =
        contentType.startsWith('image/') ||
        contentType === 'application/octet-stream' ||
        contentType === 'binary/octet-stream' ||
        contentType === '';
      if (!isCandidateImage || contentType.includes('svg') || contentType.includes('html')) {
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

      const sniffed = await sniffAndCapImageStream(upstream, request.method, MAX_CONTENT_LENGTH);
      if (!sniffed.ok) {
        return new Response(sniffed.message || 'Invalid image payload', {
          status: sniffed.status || 415,
          headers: { 'cache-control': 'no-store' },
        });
      }

      const finalMime = sniffed.detectedMime || (contentType.startsWith('image/') ? contentType : 'image/jpeg');
      const respHeaders = new Headers({
        'content-type': finalMime,
        'cache-control': 'public, max-age=86400, s-maxage=86400',
        'x-content-type-options': 'nosniff',
        'x-korotomi-relay': 'cloudflare',
      });
      if (contentLength > 0 && !upstream.headers.get('content-encoding')) {
        respHeaders.set('content-length', String(contentLength));
      }

      return new Response(request.method === 'HEAD' ? null : sniffed.stream, {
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
