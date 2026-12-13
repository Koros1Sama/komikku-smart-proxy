// AUTO-GENERATED from relay-shared/core.js via scripts/sync-relay-core.mjs — DO NOT EDIT DIRECTLY.
/**
 * Canonical shared core for Korotomi Stateless 2-Hop Image Relays
 * (Cloudflare Workers + Vercel Edge Runtime).
 *
 * Synced into `relay-cloudflare/src/_core.js` and `relay-vercel/api/_core.js`
 * via `node scripts/sync-relay-core.mjs` (CI drift-checked).
 */

export const DEFAULT_UA =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36';
export const MAX_CONTENT_LENGTH = 30 * 1024 * 1024; // 30 MB hard cap (declared & streamed)
export const FETCH_TIMEOUT_MS = 14_000;
export const MAX_REDIRECTS = 4;
const MAGIC_SNIFF_BYTES = 16;

export function decodeBase64Url(input) {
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

  // IPv6 loopback / unspecified / ULA / link-local / multicast / discard / IPv4-mapped / IPv4-compatible
  if (h.includes(':')) {
    if (
      h === '::1' ||
      h === '::' ||
      /^0*:0*:0*:0*:0*:0*:0*:[01]$/.test(h) ||
      h.startsWith('fc') ||
      h.startsWith('fd') ||
      /^fe[89ab]/.test(h) ||
      h.startsWith('ff') ||
      /^100:0*:/.test(h) ||
      h === '100::' ||
      h.startsWith('100::')
    ) {
      return true;
    }
    // IPv4-mapped (::ffff:a.b.c.d) & deprecated IPv4-compatible (::a.b.c.d) dotted forms
    const v4MappedDotted = /^::(?:ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (v4MappedDotted) {
      const a = Number(v4MappedDotted[1]);
      const b = Number(v4MappedDotted[2]);
      if (isPrivateIpv4Octets(a, b)) return true;
    }
    // WHATWG URL normalized hex IPv4-mapped (::ffff:7f00:1) & IPv4-compatible (::7f00:1 / 0:0:0:0:0:0:7f00:1)
    const v4MappedHex = /^(?:::(?:ffff:)?|(?:0+:){5}(?:ffff|0+):)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
    if (v4MappedHex) {
      const hi = parseInt(v4MappedHex[1], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      if (isPrivateIpv4Octets(a, b)) return true;
    }
    // Block 6to4 (2002::/16) and NAT64 well-known prefix (64:ff9b::/96)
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
    // Strict port allowlist: only default / 80 / 443
    if (u.port && u.port !== '80' && u.port !== '443') return null;
    if (u.username || u.password) return null;
    if (isBlockedHostname(u.hostname)) return null;
    return u;
  } catch {
    return null;
  }
}

export function cancelBodyQuietly(res) {
  try {
    if (res && res.body && !res.body.locked && typeof res.body.cancel === 'function') {
      res.body.cancel().catch(() => {});
    }
  } catch {
    // ignore
  }
}

/**
 * Verifies the leading 16 bytes match a genuine raster image format (blocks HTML/EXE/ZIP/SVG smuggling).
 */
export function detectRasterMagic(bytes) {
  if (!bytes || bytes.length < 4) return null;
  // JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'image/jpeg';
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return 'image/png';
  }
  // GIF87a / GIF89a
  if (
    bytes.length >= 6 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return 'image/gif';
  }
  // WebP: RIFF....WEBP
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'image/webp';
  }
  // BMP: BM
  if (bytes[0] === 0x42 && bytes[1] === 0x4d) return 'image/bmp';
  // AVIF / HEIF: ....ftyp(avif|avis|heic|heix|mif1)
  if (
    bytes.length >= 12 &&
    bytes[4] === 0x66 &&
    bytes[5] === 0x74 &&
    bytes[6] === 0x79 &&
    bytes[7] === 0x70
  ) {
    const brand = String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]);
    if (brand === 'avif' || brand === 'avis') return 'image/avif';
    if (brand === 'heic' || brand === 'heix' || brand === 'mif1') return 'image/heif';
  }
  return null;
}

/**
 * Peeks the first >=16 bytes from upstream.body to verify raster magic bytes, then returns a
 * streaming ReadableStream enforcing a hard [maxBytes] cap even on chunked transfers.
 * Always cancels via reader.cancel() (never upstream.body.cancel() on a locked stream).
 */
export async function sniffAndCapImageStream(upstream, method = 'GET', maxBytes = MAX_CONTENT_LENGTH) {
  if (method === 'HEAD') {
    cancelBodyQuietly(upstream);
    return { ok: true, stream: null, detectedMime: null };
  }
  if (!upstream || !upstream.body || typeof upstream.body.getReader !== 'function') {
    return { ok: false, status: 502, message: 'Empty upstream body' };
  }

  const reader = upstream.body.getReader();
  const bufferedChunks = [];
  let bufferedLen = 0;
  let reachedEof = false;

  try {
    while (bufferedLen < MAGIC_SNIFF_BYTES) {
      const { value, done } = await reader.read();
      if (done) {
        reachedEof = true;
        break;
      }
      if (value && value.byteLength > 0) {
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        bufferedLen += chunk.byteLength;
        if (bufferedLen > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413, message: 'Image too large' };
        }
        bufferedChunks.push(chunk);
      }
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  }

  const head = new Uint8Array(Math.min(bufferedLen, MAGIC_SNIFF_BYTES));
  let offset = 0;
  for (const chunk of bufferedChunks) {
    const take = Math.min(chunk.byteLength, head.byteLength - offset);
    if (take > 0) {
      head.set(chunk.subarray(0, take), offset);
      offset += take;
    }
    if (offset >= head.byteLength) break;
  }

  const detectedMime = detectRasterMagic(head);
  if (!detectedMime) {
    await reader.cancel().catch(() => {});
    return { ok: false, status: 415, message: 'Rejected non-image payload (magic byte mismatch)' };
  }

  let totalStreamed = bufferedLen;
  let chunkIdx = 0;
  const stream = new ReadableStream({
    async pull(controller) {
      if (chunkIdx < bufferedChunks.length) {
        controller.enqueue(bufferedChunks[chunkIdx++]);
        if (reachedEof && chunkIdx >= bufferedChunks.length) {
          controller.close();
        }
        return;
      }
      if (reachedEof) {
        controller.close();
        return;
      }
      try {
        const { value, done } = await reader.read();
        if (done) {
          reachedEof = true;
          controller.close();
          return;
        }
        if (value && value.byteLength > 0) {
          const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
          totalStreamed += chunk.byteLength;
          if (totalStreamed > maxBytes) {
            await reader.cancel().catch(() => {});
            controller.error(new Error('Image stream exceeded max byte cap'));
            return;
          }
          controller.enqueue(chunk);
        }
      } catch (err) {
        await reader.cancel().catch(() => {});
        controller.error(err);
      }
    },
    cancel() {
      return reader.cancel().catch(() => {});
    },
  });

  return { ok: true, stream, detectedMime };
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

export function buildUpstreamHeaders(targetUrl, refUrl) {
  const upstreamHeaders = new Headers({
    'User-Agent': DEFAULT_UA,
    Accept: 'image/avif,image/webp,image/apng,image/jpeg,image/png,image/*;q=0.8',
    'Accept-Encoding': 'identity',
    'Accept-Language': 'ar,en-US;q=0.9,en;q=0.8',
  });
  if (refUrl) {
    upstreamHeaders.set('Referer', refUrl.toString());
    upstreamHeaders.set('Origin', refUrl.origin);
  } else {
    upstreamHeaders.set('Referer', `${targetUrl.origin}/`);
  }
  return upstreamHeaders;
}
