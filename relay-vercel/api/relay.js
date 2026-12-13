/**
 * Korotomi Stateless 2-Hop Image Relay (Vercel Edge Runtime)
 * Clean ingress for BOTH wsrv.nl (ImageFetcher/9.0) AND WordPress Photon (i0-i3.wp.com),
 * avoiding Cloudflare workers.dev Browser Integrity Check and CF-Worker origin loops.
 *
 * Path-encoded protocol:
 *   GET /v1/<b64url(referer) | "-">/<b64url(imageUrl)>.jpg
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

export const config = {
  runtime: 'edge',
};

export default async function handler(request) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const reqUrl = new URL(request.url);
  const p = reqUrl.pathname;

  if (p === '/' || p === '/health' || (p === '/api/relay' && !reqUrl.searchParams.has('u') && !reqUrl.searchParams.has('path'))) {
    return new Response(
      JSON.stringify({
        status: 'ok',
        service: 'korotomi-image-relay',
        platform: 'vercel-edge',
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

  let targetRaw = '';
  let refRaw = '';

  const relPath = p.startsWith('/v1/') ? p.slice(4) : (reqUrl.searchParams.get('path') || '');
  if (relPath) {
    const slashIdx = relPath.indexOf('/');
    if (slashIdx <= 0) return new Response('Invalid relay path', { status: 400 });
    const refSeg = relPath.slice(0, slashIdx);
    let urlSeg = relPath.slice(slashIdx + 1);
    const dotIdx = urlSeg.lastIndexOf('.');
    if (dotIdx > 0) urlSeg = urlSeg.slice(0, dotIdx);
    try {
      targetRaw = decodeBase64Url(urlSeg);
      refRaw = decodeBase64Url(refSeg);
    } catch {
      return new Response('Invalid base64url encoding', { status: 400 });
    }
  } else if (reqUrl.searchParams.has('u')) {
    targetRaw = reqUrl.searchParams.get('u') || '';
    refRaw = reqUrl.searchParams.get('ref') || '';
  } else {
    return new Response('Invalid relay path', { status: 400 });
  }

  const targetUrl = parseSafeHttpUrl(targetRaw);
  if (!targetUrl) {
    return new Response('Invalid or disallowed target URL', { status: 400 });
  }

  const refUrl = parseSafeHttpUrl(refRaw);
  const upstreamHeaders = buildUpstreamHeaders(targetUrl, refUrl);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const result = await fetchWithSafeRedirects(targetUrl, request.method, upstreamHeaders, controller.signal);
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
      'cache-control': 'public, max-age=86400, s-maxage=86400, stale-while-revalidate=604800',
      'x-content-type-options': 'nosniff',
      'x-korotomi-relay': 'vercel-edge',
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
}
