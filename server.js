import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { URL } from 'node:url';
import sharp from 'sharp';
import archiver from 'archiver';
import {
  compressImageBufferV2 as compressImageBuffer,
  compressAndSliceForBundleV2 as compressAndSliceForBundle,
  detectCjpegliBinary,
  parseBoolFlag,
} from './pipeline.js';
import { translateRawImageWithLens } from './lens-translator.js';

const gzipAsync = promisify(zlib.gzip);
const gunzipAsync = promisify(zlib.gunzip);
const brotliDecompressAsync = promisify(zlib.brotliDecompress);
const inflateAsync = promisify(zlib.inflate);

const PORT = Number(process.env.PORT || 7860);
const PROXY_KEY = (process.env.PROXY_KEY || '').trim();
const KOROTOMI_RELEASE_REPO = (process.env.KOROTOMI_RELEASE_REPO || 'Koros1Sama/korotomi-releases').trim();
const KOROTOMI_RELEASES_PUBLIC_WEB = (
  process.env.KOROTOMI_RELEASES_PUBLIC_WEB || 'https://github.com/Koros1Sama/korotomi-releases'
).trim().replace(/\/+$/, '');
const KOROTOMI_RELEASE_GH_TOKEN = (process.env.KOROTOMI_RELEASE_GH_TOKEN || '').trim();
const KOROTOMI_UPDATE_KEY = (
  process.env.KOROTOMI_UPDATE_KEY || 'krtm_upd_9f4b2a7e8c1d5036e9a4f2c7b8103d5e'
).trim();
const RELEASE_CACHE_TTL_MS = 5 * 60 * 1000;
let releaseCacheEntry = { data: null, expiresAt: 0 };
const MAX_DOWNLOAD_BYTES = Number(process.env.MAX_DOWNLOAD_BYTES || 35 * 1024 * 1024); // 35 MB cap
const MAX_FETCH_BYTES = Number(process.env.MAX_FETCH_BYTES || 15 * 1024 * 1024); // 15 MB cap for HTML/JSON bridge
const FETCH_TIMEOUT_MS = Number(process.env.FETCH_TIMEOUT_MS || 15000);
const MAX_REDIRECTS = 5;
const CACHE_MAX_BYTES = Number(process.env.CACHE_MAX_BYTES || 32 * 1024 * 1024); // 32 MB RAM LRU cache
const COVER_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours for compressed covers
const HTML_CACHE_TTL_MS = 3 * 60 * 1000; // 3 minutes for catalog/chapter HTML/JSON
const TR_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes for /compress -> /tr/:id side-channel overlays
const DEFAULT_UA =
  'Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36';

// Persistent Keep-Alive pools eliminate repeated TLS handshakes on slow origins
const httpKeepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 32, maxFreeSockets: 16 });
const httpsKeepAliveAgent = new https.Agent({ keepAlive: true, maxSockets: 32, maxFreeSockets: 16 });

// Keep libvips memory strictly bounded on 512MB Render Free containers
sharp.concurrency(2);
sharp.cache({ memory: 24, files: 0, items: 20 });

// Global semaphore bounding concurrent sharp image encodes across all requests (prevents 512MB OOM)
const SHARP_MAX_CONCURRENT = Math.max(1, Number(process.env.SHARP_MAX_CONCURRENT || 2));
let sharpActive = 0;
const sharpWaiters = [];
function withSharpSlot(fn) {
  return new Promise((resolve, reject) => {
    const start = () => {
      sharpActive++;
      Promise.resolve()
        .then(fn)
        .then(resolve, reject)
        .finally(() => {
          sharpActive--;
          const next = sharpWaiters.shift();
          if (next) next();
        });
    };
    if (sharpActive < SHARP_MAX_CONCURRENT) start();
    else sharpWaiters.push(start);
  });
}

/**
 * Node 20+ autoSelectFamily-compatible custom lookup function.
 * Supports both opts.all === true (returns [{ address, family }]) and legacy single-address callback.
 */
export function createPinnedLookup(resolved) {
  return (_host, opts, cb) => {
    const callback = typeof opts === 'function' ? opts : cb;
    if (opts && typeof opts === 'object' && opts.all) {
      return callback(null, [{ address: resolved.address, family: resolved.family }]);
    }
    return callback(null, resolved.address, resolved.family);
  };
}

export function stripSensitiveCrossOriginHeaders(headersObj) {
  const clean = { ...headersObj };
  for (const key of Object.keys(clean)) {
    const lower = key.toLowerCase();
    if (
      lower === 'cookie' ||
      lower === 'authorization' ||
      lower === 'proxy-authorization' ||
      lower === 'referer' ||
      lower === 'origin'
    ) {
      delete clean[key];
    }
  }
  return clean;
}

/**
 * Bounded byte-size LRU cache with per-entry TTL for covers and /fetch GET pages.
 */
export class ByteLruCache {
  constructor(maxBytes) {
    this.maxBytes = maxBytes;
    this.totalBytes = 0;
    this.map = new Map();
  }

  get(key) {
    const entry = this.map.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.delete(key);
      return null;
    }
    // Refresh recency
    this.map.delete(key);
    this.map.set(key, entry);
    return entry.value;
  }

  set(key, value, byteLength, ttlMs) {
    if (byteLength <= 0 || byteLength > this.maxBytes * 0.25) return;
    if (this.map.has(key)) this.delete(key);
    while (this.totalBytes + byteLength > this.maxBytes && this.map.size > 0) {
      const oldestKey = this.map.keys().next().value;
      this.delete(oldestKey);
    }
    this.map.set(key, { value, byteLength, expiresAt: Date.now() + ttlMs });
    this.totalBytes += byteLength;
  }

  delete(key) {
    const existing = this.map.get(key);
    if (!existing) return;
    this.totalBytes -= existing.byteLength;
    this.map.delete(key);
  }
}

const responseCache = new ByteLruCache(CACHE_MAX_BYTES);

/**
 * Per-origin polite concurrency & pacing limiter (max 3 concurrent + 150ms spacing per host).
 * Matches real mobile Chrome browser behavior so Render's IP is never flagged by Cloudflare/WAF.
 */
export class PerOriginPoliteLimiter {
  constructor(maxConcurrent = 3, minIntervalMs = 150) {
    this.maxConcurrent = maxConcurrent;
    this.minIntervalMs = minIntervalMs;
    this.hosts = new Map();
  }

  async run(hostname, task) {
    const host = String(hostname || 'default').toLowerCase();
    let state = this.hosts.get(host);
    if (!state) {
      state = { active: 0, lastStartMs: 0, queue: [] };
      this.hosts.set(host, state);
    }

    await new Promise((resolve) => {
      const attempt = () => {
        if (state.active >= this.maxConcurrent) {
          state.queue.push(attempt);
          return;
        }
        const waitMs = Math.max(0, this.minIntervalMs - (Date.now() - state.lastStartMs));
        if (waitMs > 0) {
          state.active++;
          setTimeout(() => {
            state.lastStartMs = Date.now();
            resolve();
          }, waitMs);
        } else {
          state.active++;
          state.lastStartMs = Date.now();
          resolve();
        }
      };
      attempt();
    });

    try {
      return await task();
    } finally {
      state.active = Math.max(0, state.active - 1);
      if (state.queue.length > 0) {
        const next = state.queue.shift();
        next();
      } else if (state.active === 0) {
        // Evict idle host state when empty to prevent unbounded map growth
        this.hosts.delete(host);
      }
    }
  }
}

const originLimiter = new PerOriginPoliteLimiter(3, 150);
const SPECULATIVE_PREFETCH_MAX_PAGES = 3;
const HOST_429_COOLDOWN_MS = 10 * 60 * 1000;
const host429CooldownUntil = new Map();
const inFlightPrefetches = new Set();

const serverStats = {
  startedAt: Date.now(),
  requestsTotal: 0,
  requestsSuccess: 0,
  requestsFailed: 0,
  cacheHits: 0,
  speculativePrefetches: 0,
  rateLimit429Count: 0,
  bytesOriginalTotal: 0,
  bytesCompressedTotal: 0,
  translationsTotal: 0,
  translationsSuccess: 0,
  translationsArabicSkipped: 0,
  translationsFailed: 0,
};

/**
 * Extracts up to [maxPages] same-origin paginated next-page URLs (e.g. ?page=2..N)
 * from a page-1 HTML or JSON chapter list response for polite speculative prefetching.
 */
export function extractPaginatedNextUrls(baseUrl, bodyText, maxPages = SPECULATIVE_PREFETCH_MAX_PAGES) {
  if (!baseUrl || !bodyText || maxPages <= 0) return [];
  let parsedBase;
  try {
    parsedBase = new URL(baseUrl);
  } catch {
    return [];
  }
  const currentPageParam = parsedBase.searchParams.get('page');
  if (currentPageParam && currentPageParam !== '1') return [];

  const foundPages = new Map(); // pageNum -> resolvedUrl
  const addCandidate = (rawHref) => {
    try {
      const candidate = new URL(rawHref.replace(/&amp;/g, '&'), parsedBase);
      if (candidate.origin !== parsedBase.origin) return;
      if (candidate.pathname !== parsedBase.pathname) return;
      const p = Number(candidate.searchParams.get('page'));
      if (!Number.isInteger(p) || p < 2 || p > 20) return;
      if (!foundPages.has(p)) foundPages.set(p, candidate.toString());
    } catch {
      // ignore malformed href
    }
  };

  // Match HTML links like href="...?page=2" or href="?page=2"
  const hrefRegex = /href=["']([^"']*[?&]page=\d+[^"']*)["']/gi;
  let match;
  while ((match = hrefRegex.exec(bodyText)) !== null) {
    addCandidate(match[1]);
  }

  // Match JSON pagination fields like "last_page": 5 or "next_page_url": "..."
  const nextUrlRegex = /"next_page_url"\s*:\s*"([^"]+)"/i;
  const nextMatch = nextUrlRegex.exec(bodyText);
  if (nextMatch) {
    addCandidate(nextMatch[1].replace(/\\\//g, '/'));
  }

  const lastPageRegex = /"(?:last_page|total_pages|lastPage|totalPages)"\s*:\s*(\d+)/i;
  const lastMatch = lastPageRegex.exec(bodyText);
  if (lastMatch) {
    const lastPage = Math.min(Number(lastMatch[1]), 1 + maxPages);
    for (let p = 2; p <= lastPage; p++) {
      const u = new URL(parsedBase.toString());
      u.searchParams.set('page', String(p));
      if (!foundPages.has(p)) foundPages.set(p, u.toString());
    }
  }

  return Array.from(foundPages.entries())
    .sort((a, b) => a[0] - b[0])
    .slice(0, maxPages)
    .map(([, url]) => url);
}

function schedulePolitePaginationPrefetch(baseUrl, bodyBuffer, contentType, forwardHeaders) {
  const ct = String(contentType || '').toLowerCase();
  if (!ct.includes('html') && !ct.includes('json')) return;
  if (!bodyBuffer || bodyBuffer.length === 0 || bodyBuffer.length > 512 * 1024) return;

  let parsedBase;
  try {
    parsedBase = new URL(baseUrl);
  } catch {
    return;
  }

  const hostKey = parsedBase.hostname.toLowerCase();
  if ((host429CooldownUntil.get(hostKey) || 0) > Date.now()) return;

  const nextUrls = extractPaginatedNextUrls(baseUrl, bodyBuffer.toString('utf8'), SPECULATIVE_PREFETCH_MAX_PAGES);
  if (nextUrls.length === 0) return;

  // Run sequentially in background; each request passes through PerOriginPoliteLimiter
  void (async () => {
    for (const nextUrl of nextUrls) {
      if ((host429CooldownUntil.get(hostKey) || 0) > Date.now()) break;
      const cacheKey = `fetch:${nextUrl}`;
      if (responseCache.get(cacheKey) || inFlightPrefetches.has(cacheKey)) continue;
      inFlightPrefetches.add(cacheKey);
      try {
        const res = await safeFetchUpstreamBridge(nextUrl, {
          method: 'GET',
          headers: forwardHeaders,
          body: null,
        });
        if (res.status === 429) {
          host429CooldownUntil.set(hostKey, Date.now() + HOST_429_COOLDOWN_MS);
          break;
        }
        if (res.status === 200 && res.setCookies.length === 0 && res.body.length <= 512 * 1024) {
          responseCache.set(cacheKey, res, res.body.length, HTML_CACHE_TTL_MS);
          serverStats.speculativePrefetches++;
        }
      } catch {
        // Speculative prefetch failure is non-fatal; stop prefetching further pages for this origin
        break;
      } finally {
        inFlightPrefetches.delete(cacheKey);
      }
    }
  })();
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, CGNAT, multicast, or unspecified range (SSRF defense).
 */
export function isPrivateOrReservedIp(rawIp) {
  if (!rawIp) return true;
  let ip = rawIp.trim().toLowerCase();

  // Strip IPv6 zone ID if present (e.g. fe80::1%eth0)
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    const rest = ip.slice(7);
    if (net.isIPv4(rest)) {
      return isPrivateOrReservedIp(rest);
    }
    // Hex form like ::ffff:7f00:0001
    const hexParts = rest.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIp(v4);
      }
    }
    return true;
  }

  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / IMDS
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
    if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // fc00::/7 ULA
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return true; // fe80::/10
    if (ip.startsWith('ff')) return true; // multicast
    if (ip.startsWith('2001:db8:')) return true; // documentation
    return false;
  }

  return true;
}

/**
 * Resolves a hostname and returns a verified public IP address, preventing DNS rebinding.
 */
async function resolveAndValidateHost(hostname) {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new HttpError(403, 'Blocked private or reserved IP address');
    }
    return { address: hostname, family: net.isIPv6(hostname) ? 6 : 4 };
  }

  const results = await dns.promises.lookup(hostname, { all: true });
  if (!results || results.length === 0) {
    throw new HttpError(404, 'Origin hostname could not be resolved');
  }
  for (const entry of results) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new HttpError(403, 'Origin resolved to a private or reserved IP address');
    }
  }
  return results[0];
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function validateTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new HttpError(400, 'Invalid target URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new HttpError(400, 'Only HTTP and HTTPS protocols are allowed');
  }
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (port !== 80 && port !== 443) {
    throw new HttpError(403, 'Only ports 80 and 443 are allowed');
  }
  return parsed;
}

function sanitizeReferer(rawRef) {
  if (!rawRef) return undefined;
  try {
    const u = new URL(rawRef);
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      return u.toString();
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/**
 * Detects image type from binary magic bytes (rejects HTML/JSON/SVG/unknown).
 */
export function detectImageMagic(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpeg';
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'png';
  // GIF: GIF87a / GIF89a
  if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return 'gif';
  // WEBP: RIFF....WEBP
  if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'webp';
  // BMP: BM
  if (buf[0] === 0x42 && buf[1] === 0x4d) return 'bmp';
  // AVIF / HEIF: ....ftypavif / heic / mif1
  if (buf.toString('ascii', 4, 8) === 'ftyp') {
    const brand = buf.toString('ascii', 8, 12);
    if (brand === 'avif' || brand === 'avis') return 'avif';
    if (brand === 'heic' || brand === 'heix' || brand === 'mif1') return 'heif';
  }
  return null;
}

export function validateUpstreamResponseCompleteness(complete, contentLengthHeader, actualBytes, method = 'GET') {
  if (!complete) {
    return 'Upstream response stream terminated prematurely';
  }
  const expectedLen = Number(contentLengthHeader || 0);
  if (String(method || 'GET').toUpperCase() !== 'HEAD' && expectedLen > 0 && actualBytes !== expectedLen) {
    return `Upstream response truncated (${actualBytes}/${expectedLen})`;
  }
  return null;
}

export function computeBundleDigitCount(pages, totalPagesHint = 0) {
  const list = Array.isArray(pages) ? pages : [];
  let maxVal = list.length;
  for (const p of list) {
    const idx = Number(p?.index);
    if (Number.isInteger(idx) && idx > maxVal) {
      maxVal = idx;
    }
  }
  const hint = Number(totalPagesHint);
  if (Number.isInteger(hint) && hint > maxVal) {
    maxVal = hint;
  }
  return Math.max(3, String(maxVal).length);
}

/**
 * Performs an SSRF-safe HTTP(S) GET with pinned DNS IP and manual redirect validation.
 */
async function safeFetchImageBuffer(targetUrl, { referer, userAgent } = {}) {
  const safeRef = sanitizeReferer(referer);
  const safeUa = (userAgent || DEFAULT_UA).replace(/[\r\n]/g, ' ').slice(0, 300);

  let currentUrl = targetUrl;
  let currentRef = safeRef;

  for (let depth = 0; depth <= MAX_REDIRECTS; depth++) {
    const parsed = validateTargetUrl(currentUrl);
    const resolved = await resolveAndValidateHost(parsed.hostname);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;

    const reqHeaders = {
      'User-Agent': safeUa,
      Accept: 'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8,*/*;q=0.5',
      'Accept-Language': 'ar,en-US;q=0.9,en;q=0.8',
      'Accept-Encoding': 'identity',
    };
    if (currentRef) {
      reqHeaders['Referer'] = currentRef;
      try {
        reqHeaders['Origin'] = new URL(currentRef).origin;
      } catch {
        // ignore invalid origin
      }
    }

    // Release originLimiter slot BEFORE following any redirect (prevents same-host deadlock!)
    const hop = await originLimiter.run(parsed.hostname, () => new Promise((resolve, reject) => {
      let settled = false;
      const doneResolve = (val) => {
        if (!settled) {
          settled = true;
          resolve(val);
        }
      };
      const doneReject = (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      const options = {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        headers: reqHeaders,
        timeout: FETCH_TIMEOUT_MS,
        agent: isHttps ? httpsKeepAliveAgent : httpKeepAliveAgent,
        lookup: createPinnedLookup(resolved),
      };

      const req = transport.request(options, (res) => {
        const status = res.statusCode || 0;

        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsed).toString();
          } catch {
            return doneReject(new HttpError(502, 'Invalid redirect location'));
          }
          const sameOrigin = new URL(nextUrl).origin === parsed.origin;
          return doneResolve({ redirectTo: nextUrl, sameOrigin });
        }

        if (status < 200 || status >= 300) {
          res.resume();
          if (status === 429) serverStats.rateLimit429Count++;
          return doneReject(new HttpError(status === 403 || status === 429 ? status : 502, `Upstream returned HTTP ${status}`));
        }

        const contentLen = Number(res.headers['content-length'] || 0);
        if (contentLen > MAX_DOWNLOAD_BYTES) {
          res.destroy();
          return doneReject(new HttpError(413, 'Upstream image exceeds max size cap'));
        }

        const chunks = [];
        let totalBytes = 0;

        res.on('data', (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes > MAX_DOWNLOAD_BYTES) {
            res.destroy();
            return doneReject(new HttpError(413, 'Upstream image exceeded max download size'));
          }
          chunks.push(chunk);
        });

        res.on('aborted', () => {
          doneReject(new HttpError(502, 'Upstream image response aborted'));
        });

        res.on('end', () => {
          const buffer = Buffer.concat(chunks);
          const completenessErr = validateUpstreamResponseCompleteness(
            res.complete,
            res.headers['content-length'],
            buffer.length,
            'GET',
          );
          if (completenessErr) {
            return doneReject(new HttpError(502, completenessErr));
          }
          const magic = detectImageMagic(buffer);
          if (!magic) {
            return doneReject(new HttpError(502, 'Upstream response is not a valid raster image (possible HTML/CF challenge)'));
          }
          doneResolve({ buffer, magic, upstreamStatus: status });
        });

        res.on('error', (err) => doneReject(new HttpError(502, err.message)));
      });

      req.on('timeout', () => {
        req.destroy();
        doneReject(new HttpError(504, 'Upstream fetch timed out'));
      });
      req.on('error', (err) => doneReject(new HttpError(502, err.message)));
      req.end();
    }));

    if (hop.redirectTo) {
      currentUrl = hop.redirectTo;
      if (!hop.sameOrigin) currentRef = undefined;
      continue;
    }
    return hop;
  }

  throw new HttpError(502, 'Too many redirects');
}

function checkAuth(req, parsedUrl) {
  if (!PROXY_KEY) return true;
  const headerKey = (req.headers['x-proxy-key'] || '').toString().trim();
  const queryKey = (parsedUrl.searchParams.get('key') || '').trim();
  return headerKey === PROXY_KEY || queryKey === PROXY_KEY;
}

const BLOCKED_FORWARD_HEADERS = new Set([
  'host',
  'connection',
  'content-length',
  'transfer-encoding',
  'accept-encoding',
  'keep-alive',
  'upgrade',
  'proxy-authorization',
  'proxy-connection',
]);

/**
 * Decodes Base64-encoded JSON header map from X-Target-Headers, filtering out hop-by-hop headers.
 */
export function parseForwardedHeaders(encodedHeader, fallbackRef, fallbackUa, fallbackContentType = null) {
  const clean = {
    'User-Agent': (fallbackUa || DEFAULT_UA).replace(/[\r\n]/g, ' ').slice(0, 300),
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8',
    'Accept-Encoding': 'gzip, deflate, br',
  };
  const setCaseInsensitive = (key, val) => {
    const lower = key.toLowerCase();
    for (const existing of Object.keys(clean)) {
      if (existing.toLowerCase() === lower) {
        delete clean[existing];
      }
    }
    clean[key] = val;
  };
  const safeRef = sanitizeReferer(fallbackRef);
  if (safeRef) {
    setCaseInsensitive('Referer', safeRef);
  }
  const safeCt = String(fallbackContentType || '').replace(/[\r\n]/g, ' ').trim().slice(0, 256);
  if (safeCt && !safeCt.toLowerCase().startsWith('application/octet-stream')) {
    setCaseInsensitive('Content-Type', safeCt);
  }

  if (encodedHeader) {
    try {
      const jsonStr = Buffer.from(String(encodedHeader), 'base64').toString('utf8');
      const parsed = JSON.parse(jsonStr);
      if (parsed && typeof parsed === 'object') {
        for (const [rawKey, rawVal] of Object.entries(parsed)) {
          const k = String(rawKey).trim();
          const lower = k.toLowerCase();
          if (
            !k ||
            BLOCKED_FORWARD_HEADERS.has(lower) ||
            lower.startsWith('x-proxy-') ||
            lower.startsWith('x-target-') ||
            lower.startsWith('x-forwarded-') ||
            lower.startsWith('cf-')
          ) {
            continue;
          }
          const val = String(rawVal ?? '').replace(/[\r\n]/g, ' ').slice(0, 4096);
          if (val) setCaseInsensitive(k, val);
        }
      }
    } catch {
      // ignore malformed X-Target-Headers and use defaults
    }
  }
  return clean;
}

async function decompressUpstreamBody(buffer, contentEncoding) {
  const enc = String(contentEncoding || '').toLowerCase().trim();
  if (!enc || buffer.length === 0) return buffer;
  const opts = { maxOutputLength: MAX_FETCH_BYTES };
  try {
    if (enc.includes('br')) return await brotliDecompressAsync(buffer, opts);
    if (enc.includes('gzip')) return await gunzipAsync(buffer, opts);
    if (enc.includes('deflate')) return await inflateAsync(buffer, opts);
  } catch (err) {
    if (err && err.code === 'ERR_BUFFER_TOO_LARGE') {
      throw new HttpError(413, 'Decompressed upstream body exceeds size cap');
    }
    return buffer;
  }
  return buffer;
}

function readRawBody(req, maxBytes = 2 * 1024 * 1024) {
  if (Buffer.isBuffer(req.body)) return Promise.resolve(req.body);
  if (typeof req.body === 'string') return Promise.resolve(Buffer.from(req.body, 'utf8'));
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (c) => {
      len += c.length;
      if (len > maxBytes) {
        req.destroy();
        return reject(new HttpError(413, 'Request body too large'));
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', (e) => reject(new HttpError(400, e.message)));
  });
}

/**
 * SSRF-hardened Zero-VPN source fetch bridge for HTML/JSON/AJAX catalog & chapter requests.
 */
async function safeFetchUpstreamBridge(
  targetUrl,
  { method = 'GET', headers = {}, body = null, collectedCookies = [] } = {},
) {
  let currentUrl = targetUrl;
  let currentMethod = ['GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE'].includes(String(method).toUpperCase())
    ? String(method).toUpperCase()
    : 'GET';
  let currentHeaders = { ...headers };
  let currentBody = body;

  for (let depth = 0; depth <= MAX_REDIRECTS; depth++) {
    const parsed = validateTargetUrl(currentUrl);
    const resolved = await resolveAndValidateHost(parsed.hostname);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;

    const reqHeaders = { ...currentHeaders };
    const hasBodyMethod = currentMethod === 'POST' || currentMethod === 'PUT' || currentMethod === 'PATCH';
    if (hasBodyMethod) {
      // Always include Content-Length (including "0" for empty Madara POST /ajax/chapters/ calls)
      // so strict Nginx/Cloudflare/WordPress servers never reject with HTTP 400/411!
      reqHeaders['Content-Length'] = String(currentBody ? currentBody.length : 0);
    } else {
      delete reqHeaders['Content-Length'];
      delete reqHeaders['content-length'];
    }

    // Release originLimiter slot BEFORE following redirects (prevents same-host deadlock!)
    const hop = await originLimiter.run(parsed.hostname, () => new Promise((resolve, reject) => {
      const options = {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: currentMethod,
        headers: reqHeaders,
        timeout: FETCH_TIMEOUT_MS,
        agent: isHttps ? httpsKeepAliveAgent : httpKeepAliveAgent,
        lookup: createPinnedLookup(resolved),
      };

      const req = transport.request(options, (res) => {
        const status = res.statusCode || 502;
        if (status === 429) {
          serverStats.rateLimit429Count++;
          host429CooldownUntil.set(parsed.hostname.toLowerCase(), Date.now() + HOST_429_COOLDOWN_MS);
        }
        const rawSetCookie = res.headers['set-cookie'];
        if (Array.isArray(rawSetCookie)) {
          collectedCookies.push(...rawSetCookie);
        } else if (typeof rawSetCookie === 'string') {
          collectedCookies.push(rawSetCookie);
        }

        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsed).toString();
          } catch {
            return reject(new HttpError(502, 'Invalid redirect location'));
          }
          const sameOrigin = new URL(nextUrl).origin === parsed.origin;
          const convertToGet = status === 301 || status === 302 || status === 303;
          let nextHeaders = sameOrigin ? { ...reqHeaders } : stripSensitiveCrossOriginHeaders(reqHeaders);
          if (convertToGet) {
            delete nextHeaders['Content-Type'];
            delete nextHeaders['content-type'];
            delete nextHeaders['Content-Length'];
          }
          return resolve({
            redirectTo: nextUrl,
            nextMethod: convertToGet ? 'GET' : currentMethod,
            nextHeaders,
            nextBody: convertToGet ? null : currentBody,
          });
        }

        const chunks = [];
        let totalBytes = 0;

        res.on('data', (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes > MAX_FETCH_BYTES) {
            res.destroy();
            return reject(new HttpError(413, 'Upstream response exceeded max bridge size'));
          }
          chunks.push(chunk);
        });

        res.on('aborted', () => {
          reject(new HttpError(502, 'Upstream bridge response aborted'));
        });

        res.on('end', () => {
          const rawBody = Buffer.concat(chunks);
          const completenessErr = validateUpstreamResponseCompleteness(
            res.complete,
            res.headers['content-length'],
            rawBody.length,
            currentMethod,
          );
          if (completenessErr) {
            return reject(new HttpError(502, completenessErr));
          }
          resolve({
            status,
            contentType: res.headers['content-type'] || 'text/html; charset=utf-8',
            rawBody,
            contentEncoding: res.headers['content-encoding'],
            finalUrl: parsed.toString(),
            setCookies: collectedCookies,
          });
        });

        res.on('error', (err) => reject(new HttpError(502, err.message)));
      });

      req.on('timeout', () => {
        req.destroy();
        reject(new HttpError(504, 'Upstream bridge fetch timed out'));
      });
      req.on('error', (err) => reject(new HttpError(502, err.message)));
      if (currentBody && currentBody.length > 0 && hasBodyMethod) {
        req.write(currentBody);
      }
      req.end();
    }));

    if (hop.redirectTo) {
      currentUrl = hop.redirectTo;
      currentMethod = hop.nextMethod;
      currentHeaders = hop.nextHeaders;
      currentBody = hop.nextBody;
      continue;
    }

    const decompressed = await decompressUpstreamBody(hop.rawBody, hop.contentEncoding);
    return {
      status: hop.status,
      contentType: hop.contentType,
      body: decompressed,
      finalUrl: hop.finalUrl,
      setCookies: hop.setCookies,
    };
  }

  throw new HttpError(502, 'Too many redirects');
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return Promise.resolve(req.body);
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (c) => {
      len += c.length;
      if (len > maxBytes) {
        req.destroy();
        return reject(new HttpError(413, 'Request JSON too large'));
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new HttpError(400, 'Invalid JSON body'));
      }
    });
    req.on('error', (e) => reject(new HttpError(400, e.message)));
  });
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  async function next() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx], idx);
    }
  }
  const workers = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(workers);
  return results;
}

function timingSafeEqualStr(a, b) {
  if (!a || !b) return false;
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function checkKorotomiUpdateAuth(req, parsedUrl) {
  const supplied = (
    req.headers['x-korotomi-update-key'] ||
    parsedUrl.searchParams.get('k') ||
    ''
  )
    .toString()
    .trim();
  return timingSafeEqualStr(supplied, KOROTOMI_UPDATE_KEY);
}

export function sanitizeKorotomiReleases(rawReleases, publicOrigin, updateKey) {
  if (!Array.isArray(rawReleases)) return [];
  const encodedKey = encodeURIComponent(updateKey);
  return rawReleases
    .filter((rel) => rel && !rel.draft && typeof rel.tag_name === 'string')
    .map((rel) => {
      const apkAssets = (Array.isArray(rel.assets) ? rel.assets : [])
        .filter((a) => a && typeof a.name === 'string' && a.name.toLowerCase().endsWith('.apk') && Number.isInteger(a.id))
        .map((a) => ({
          name: a.name,
          browser_download_url: `${publicOrigin}/korotomi-update/asset/${a.id}?k=${encodedKey}`,
        }));
      return {
        tag_name: rel.tag_name,
        body: typeof rel.body === 'string' ? rel.body : '',
        html_url: `${KOROTOMI_RELEASES_PUBLIC_WEB}/releases/tag/${encodeURIComponent(rel.tag_name)}`,
        prerelease: Boolean(rel.prerelease),
        draft: false,
        assets: apkAssets,
      };
    })
    .filter((rel) => rel.assets.length > 0);
}

function fetchGithubApiJson(apiPath) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: 'api.github.com',
        path: apiPath,
        method: 'GET',
        agent: httpsKeepAliveAgent,
        timeout: FETCH_TIMEOUT_MS,
        headers: {
          Authorization: `Bearer ${KOROTOMI_RELEASE_GH_TOKEN}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'Korotomi-Update-Gateway/1.0',
        },
      },
      (res) => {
        const chunks = [];
        let len = 0;
        res.on('data', (c) => {
          len += c.length;
          if (len > 4 * 1024 * 1024) {
            res.destroy();
            return reject(new HttpError(502, 'GitHub releases payload too large'));
          }
          chunks.push(c);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if ((res.statusCode || 500) >= 400) {
            return reject(new HttpError(res.statusCode === 404 ? 404 : 502, `GitHub API HTTP ${res.statusCode}`));
          }
          try {
            resolve(JSON.parse(text));
          } catch {
            reject(new HttpError(502, 'Invalid JSON from GitHub API'));
          }
        });
        res.on('error', (err) => reject(new HttpError(502, err.message)));
      },
    );
    req.on('timeout', () => {
      req.destroy();
      reject(new HttpError(504, 'GitHub API timed out'));
    });
    req.on('error', (err) => reject(new HttpError(502, err.message)));
    req.end();
  });
}

function resolvePrivateAssetSignedUrl(assetId) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: 'api.github.com',
        path: `/repos/${KOROTOMI_RELEASE_REPO}/releases/assets/${assetId}`,
        method: 'GET',
        agent: httpsKeepAliveAgent,
        timeout: FETCH_TIMEOUT_MS,
        headers: {
          Authorization: `Bearer ${KOROTOMI_RELEASE_GH_TOKEN}`,
          Accept: 'application/octet-stream',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'Korotomi-Update-Gateway/1.0',
        },
      },
      (res) => {
        res.resume();
        const status = res.statusCode || 500;
        if (status >= 300 && status < 400 && res.headers.location) {
          return resolve(res.headers.location);
        }
        return reject(new HttpError(status === 404 ? 404 : 502, `Asset lookup failed (HTTP ${status})`));
      },
    );
    req.on('timeout', () => {
      req.destroy();
      reject(new HttpError(504, 'GitHub asset lookup timed out'));
    });
    req.on('error', (err) => reject(new HttpError(502, err.message)));
    req.end();
  });
}

async function handleKorotomiUpdateRequest(req, res, parsedUrl, path) {
  if (!checkKorotomiUpdateAuth(req, parsedUrl)) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unauthorized update client' }));
    return;
  }
  if (!KOROTOMI_RELEASE_GH_TOKEN) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Update gateway token not configured on server' }));
    return;
  }

  const proto = (req.headers['x-forwarded-proto'] || 'https').toString().split(',')[0].trim();
  const host = (req.headers['x-forwarded-host'] || req.headers.host || 'komikku-smart-proxy.onrender.com')
    .toString()
    .split(',')[0]
    .trim();
  const publicOrigin = `${proto}://${host}`;
  const suppliedKey = (req.headers['x-korotomi-update-key'] || parsedUrl.searchParams.get('k') || '')
    .toString()
    .trim();

  if (path === '/korotomi-update/releases' || path === '/korotomi-update/latest') {
    try {
      const forceRefresh = parsedUrl.searchParams.get('refresh') === '1';
      let rawReleases = !forceRefresh && releaseCacheEntry.data && Date.now() < releaseCacheEntry.expiresAt
        ? releaseCacheEntry.data
        : null;
      if (!rawReleases) {
        rawReleases = await fetchGithubApiJson(`/repos/${KOROTOMI_RELEASE_REPO}/releases?per_page=10`);
        releaseCacheEntry = { data: rawReleases, expiresAt: Date.now() + RELEASE_CACHE_TTL_MS };
      }
      const releases = sanitizeKorotomiReleases(rawReleases, publicOrigin, suppliedKey);
      if (path === '/korotomi-update/latest') {
        const latest = releases.find((r) => !r.prerelease) || releases[0];
        if (!latest) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'No release available' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'private, max-age=120' });
        res.end(JSON.stringify(latest));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'private, max-age=120' });
      res.end(JSON.stringify(releases));
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 502;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message || 'Release check failed' }));
    }
    return;
  }

  const assetMatch = /^\/korotomi-update\/asset\/(\d+)$/.exec(path);
  if (assetMatch) {
    try {
      const signedUrl = await resolvePrivateAssetSignedUrl(assetMatch[1]);
      // Default: 302 Redirect directly to GitHub's short-lived signed CDN URL (saves 99.99% of Render's 5 GB/mo quota
      // and supports native Range/206 downloads). Pass ?stream=1 to force server-side streaming fallback.
      const forceStream = parsedUrl.searchParams.get('stream') === '1';
      if (!forceStream) {
        res.writeHead(302, {
          Location: signedUrl,
          'Cache-Control': 'private, no-store',
        });
        res.end();
        return;
      }

      const cdnParsed = new URL(signedUrl);
      const upstreamHeaders = { 'User-Agent': 'Korotomi-Update-Gateway/1.0' };
      if (req.headers.range) {
        upstreamHeaders.Range = req.headers.range;
      }

      await new Promise((resolve, reject) => {
        let settled = false;
        const doneResolve = () => {
          if (!settled) {
            settled = true;
            resolve();
          }
        };
        const doneReject = (e) => {
          if (!settled) {
            settled = true;
            reject(e);
          }
        };

        const cdnReq = https.request(
          {
            hostname: cdnParsed.hostname,
            port: cdnParsed.port || 443,
            path: `${cdnParsed.pathname}${cdnParsed.search}`,
            method: 'GET',
            timeout: 60_000,
            headers: upstreamHeaders,
          },
          (cdnRes) => {
            const outHeaders = {
              'Content-Type': cdnRes.headers['content-type'] || 'application/vnd.android.package-archive',
              'Cache-Control': 'private, no-store',
            };
            if (cdnRes.headers['content-length']) outHeaders['Content-Length'] = cdnRes.headers['content-length'];
            if (cdnRes.headers['content-range']) outHeaders['Content-Range'] = cdnRes.headers['content-range'];
            if (cdnRes.headers['accept-ranges']) outHeaders['Accept-Ranges'] = cdnRes.headers['accept-ranges'];
            if (cdnRes.headers.etag) outHeaders.ETag = cdnRes.headers.etag;
            if (cdnRes.headers['content-disposition']) {
              outHeaders['Content-Disposition'] = cdnRes.headers['content-disposition'];
            }
            res.writeHead(cdnRes.statusCode || 200, outHeaders);
            // MUST use { end: false } so res.end() is NEVER called before we verify cdnRes.complete === true!
            cdnRes.pipe(res, { end: false });
            cdnRes.on('end', () => {
              if (!cdnRes.complete) {
                doneReject(new HttpError(502, 'Upstream APK stream ended prematurely'));
              } else {
                if (!res.writableEnded) res.end();
                doneResolve();
              }
            });
            cdnRes.on('aborted', () => doneReject(new HttpError(502, 'Upstream APK stream aborted')));
            cdnRes.on('error', doneReject);
          },
        );
        const onClientClose = () => {
          if (!res.writableEnded) cdnReq.destroy();
          doneResolve();
        };
        const onClientError = () => {
          cdnReq.destroy();
          doneResolve();
        };
        if (typeof res.on === 'function') {
          res.on('close', onClientClose);
          res.on('error', onClientError);
        }
        cdnReq.on('timeout', () => {
          cdnReq.destroy();
          doneReject(new HttpError(504, 'APK stream timed out'));
        });
        cdnReq.on('error', (err) => doneReject(new HttpError(502, err.message)));
        cdnReq.end();
      });
    } catch (err) {
      if (!res.headersSent) {
        const status = err instanceof HttpError ? err.status : 502;
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message || 'APK download failed' }));
      } else if (!res.writableEnded) {
        // Destroy socket on mid-stream error so client NEVER mistakes a truncated stream for clean EOF
        res.destroy(err instanceof Error ? err : new Error('APK stream interrupted'));
      }
    }
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
}

export async function handleRequest(req, res) {
  if (typeof res.on === 'function') {
    res.on('error', () => {});
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(req.url || '/', `http://localhost:${PORT}`);
  } catch {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Malformed request URL' }));
    return;
  }
  try {
    await handleRequestInner(req, res, parsedUrl);
  } catch (err) {
    if (!res.headersSent) {
      const status = err instanceof HttpError ? err.status : 500;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err?.message || 'Internal server error' }));
    } else if (!res.writableEnded) {
      res.destroy(err instanceof Error ? err : new Error('Request stream error'));
    }
  }
}

async function handleRequestInner(req, res, parsedUrl) {
  const path = parsedUrl.pathname;

  if (req.method === 'GET' && path.startsWith('/korotomi-update/')) {
    await handleKorotomiUpdateRequest(req, res, parsedUrl, path);
    return;
  }

  if (req.method === 'GET' && path === '/health') {
    const wantsAuthVerify =
      parsedUrl.searchParams.get('verify') === '1' || Boolean(req.headers['x-proxy-key']);
    if (wantsAuthVerify && !checkAuth(req, parsedUrl)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid proxy key' }));
      return;
    }

    const mem = process.memoryUsage();
    const hasCjpegli = Boolean(await detectCjpegliBinary());
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        status: 'ok',
        service: 'komikku-smart-proxy',
        version: '2.5.0',
        engine: hasCjpegli ? 'sharp/libvips + google/jpegli' : 'sharp/libvips',
        features: [
          'avif-auto',
          'webp-sharp-yuv',
          hasCjpegli ? 'google-jpegli' : 'mozjpeg-444',
          'smart-gutter-trim',
          'oled-bw-noise-snap',
          'auto-bw-detect',
          'hazy-scan-leveling',
          'adaptive-complexity',
          'seam-aware-slicing',
          'referer-forward',
          'tall-fallback',
          'chapter-bundle-cbz-streaming',
          'zero-vpn-bridge',
          'polite-pagination-prefetch',
          'lru-ram-cache',
          'keepalive-pool',
          'polite-anti-ban-limiter',
          'lens-translate-ar',
        ],
        authRequired: Boolean(PROXY_KEY),
        uptimeSec: Math.round((Date.now() - serverStats.startedAt) / 1000),
        memoryMb: Math.round(mem.rss / (1024 * 1024)),
        cache: {
          entries: responseCache.map.size,
          usedMb: Number((responseCache.totalBytes / (1024 * 1024)).toFixed(2)),
          maxMb: Math.round(CACHE_MAX_BYTES / (1024 * 1024)),
          hits: serverStats.cacheHits,
        },
        stats: serverStats,
      }),
    );
    return;
  }

  if (!checkAuth(req, parsedUrl)) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unauthorized: invalid or missing proxy key' }));
    return;
  }

  // Translation overlay side-channel endpoint populated by /compress?tr=1
  if (req.method === 'GET' && path.startsWith('/tr/')) {
    const trId = path.slice(4).trim();
    if (!/^[a-f0-9]{16,40}$/i.test(trId)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid translation id' }));
      return;
    }
    const cachedTr = responseCache.get(`tr:${trId}`);
    if (!cachedTr) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Translation overlay expired or not found' }));
      return;
    }
    const acceptsGzip = String(req.headers['accept-encoding'] || '').includes('gzip');
    const outBuf = acceptsGzip && cachedTr.gzipBuf ? cachedTr.gzipBuf : cachedTr.jsonBuf;
    const outHeaders = {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': outBuf.length,
      'Cache-Control': 'private, max-age=300',
    };
    if (acceptsGzip && cachedTr.gzipBuf) {
      outHeaders['Content-Encoding'] = 'gzip';
    }
    res.writeHead(200, outHeaders);
    res.end(outBuf);
    return;
  }

  // Zero-VPN Source Bridge endpoint for browsing blocked manga/manhwa sources without VPN
  if ((req.method === 'POST' || req.method === 'GET') && path === '/fetch') {
    serverStats.requestsTotal++;
    const targetUrl = (req.headers['x-target-url'] || parsedUrl.searchParams.get('url') || '').toString().trim();
    if (!targetUrl) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing target URL (X-Target-Url header or url param)' }));
      return;
    }

    try {
      const targetMethod = (req.headers['x-target-method'] || parsedUrl.searchParams.get('method') || 'GET')
        .toString()
        .toUpperCase();
      const isBodyMethod = targetMethod === 'POST' || targetMethod === 'PUT' || targetMethod === 'PATCH';
      const forwardHeaders = parseForwardedHeaders(
        req.headers['x-target-headers'],
        parsedUrl.searchParams.get('ref') || req.headers['x-target-referer'],
        parsedUrl.searchParams.get('ua') || req.headers['user-agent'],
        isBodyMethod ? req.headers['content-type'] : null,
      );
      const reqBody = req.method === 'POST' ? await readRawBody(req) : null;
      const clientAcceptsGzip = String(req.headers['accept-encoding'] || '').includes('gzip');
      const hasAuthHeader = Object.keys(forwardHeaders).some((k) => {
        const lk = k.toLowerCase();
        return lk === 'authorization' || lk === 'cookie' || lk === 'proxy-authorization';
      });
      const noCacheReq =
        String(forwardHeaders['Cache-Control'] || forwardHeaders['cache-control'] || '').includes('no-cache') ||
        hasAuthHeader;
      const fetchCacheKey = targetMethod === 'GET' && !noCacheReq ? `fetch:${targetUrl}` : null;

      let upstream = fetchCacheKey ? responseCache.get(fetchCacheKey) : null;
      let cacheStatus = 'MISS';
      if (upstream) {
        cacheStatus = 'HIT';
        serverStats.cacheHits++;
      } else {
        upstream = await safeFetchUpstreamBridge(targetUrl, {
          method: targetMethod,
          headers: forwardHeaders,
          body: reqBody,
        });
        if (
          fetchCacheKey &&
          upstream.status === 200 &&
          upstream.setCookies.length === 0 &&
          upstream.body.length <= 512 * 1024
        ) {
          responseCache.set(fetchCacheKey, upstream, upstream.body.length, HTML_CACHE_TTL_MS);
          schedulePolitePaginationPrefetch(targetUrl, upstream.body, upstream.contentType, forwardHeaders);
        }
      }

      const shouldGzip = clientAcceptsGzip && upstream.body.length > 512;
      const outBody = shouldGzip ? await gzipAsync(upstream.body) : upstream.body;

      serverStats.requestsSuccess++;
      const resHeaders = {
        'Content-Type': upstream.contentType,
        'Content-Length': outBody.length,
        'X-Final-Url': upstream.finalUrl,
        'X-Upstream-Status': String(upstream.status),
        'X-Proxy-Bridge': 'komikku-v2',
        'X-Cache': cacheStatus,
      };
      if (shouldGzip) {
        resHeaders['Content-Encoding'] = 'gzip';
      }
      if (upstream.setCookies.length > 0) {
        resHeaders['X-Upstream-Set-Cookie'] = Buffer.from(
          JSON.stringify(upstream.setCookies),
          'utf8',
        ).toString('base64');
      }

      res.writeHead(upstream.status, resHeaders);
      res.end(outBody);
    } catch (err) {
      serverStats.requestsFailed++;
      const status = err instanceof HttpError ? err.status : 502;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message || 'Zero-VPN bridge fetch failed' }));
    }
    return;
  }

  // Single-image smart compression endpoint (compatible with Bandwidth Hero & Komikku Smart Proxy)
  if (req.method === 'GET' && (path === '/' || path === '/compress')) {
    serverStats.requestsTotal++;
    const targetUrl = parsedUrl.searchParams.get('url');
    if (!targetUrl) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing required "url" query parameter' }));
      return;
    }

    try {
      const referer = parsedUrl.searchParams.get('ref') || req.headers['x-target-referer'];
      const userAgent = parsedUrl.searchParams.get('ua') || req.headers['user-agent'];
      const wParam = parsedUrl.searchParams.get('w');
      const qParam = parsedUrl.searchParams.get('q') ?? parsedUrl.searchParams.get('l');
      const jpgParam = parsedUrl.searchParams.get('jpg');
      const bwParam = parsedUrl.searchParams.get('bw');
      const fmtParam = parsedUrl.searchParams.get('fmt');
      const wantTr = parseBoolFlag(parsedUrl.searchParams.get('tr'), false);
      const targetLang = (parsedUrl.searchParams.get('tl') || 'ar').trim() || 'ar';
      const isCoverRequest = !wantTr && Number(wParam) > 0 && Number(wParam) <= 480;
      const coverCacheKey = isCoverRequest
        ? `cover:${targetUrl}|${wParam}|${qParam}|${jpgParam}|${bwParam}|${fmtParam}`
        : null;

      if (coverCacheKey) {
        const cached = responseCache.get(coverCacheKey);
        if (cached) {
          serverStats.cacheHits++;
          serverStats.requestsSuccess++;
          res.writeHead(200, {
            ...cached.headers,
            'X-Cache': 'HIT',
          });
          res.end(cached.buffer);
          return;
        }
      }

      const { buffer: origBuf, magic } = await safeFetchImageBuffer(targetUrl, { referer, userAgent });
      const result = await withSharpSlot(() =>
        compressImageBuffer(origBuf, magic, {
          w: wParam,
          q: qParam,
          jpg: jpgParam,
          bw: bwParam,
          fmt: fmtParam,
          trim: parsedUrl.searchParams.get('trim'),
          autobw: parsedUrl.searchParams.get('autobw'),
          adaptive: parsedUrl.searchParams.get('adaptive'),
          onPreQuantized: wantTr
            ? (rawPixels, info) => translateRawImageWithLens(rawPixels, info, { targetLang })
            : null,
        }),
      );

      const saved = Math.max(0, origBuf.length - result.buffer.length);
      serverStats.requestsSuccess++;
      serverStats.bytesOriginalTotal += origBuf.length;
      serverStats.bytesCompressedTotal += result.buffer.length;

      const headers = {
        'Content-Type': result.contentType,
        'Content-Length': result.buffer.length,
        'X-Content-Type-Options': 'nosniff',
        'X-Original-Size': String(origBuf.length),
        'X-Compressed-Size': String(result.buffer.length),
        'X-Saved-Bytes': String(saved),
        'X-Proxy-Tier': result.tierLabel,
        'X-Format': result.formatName || result.ext,
        'X-Cache': 'MISS',
        'Cache-Control': isCoverRequest ? 'public, max-age=86400' : 'private, max-age=86400',
      };
      if (result.trimmedPx > 0) {
        headers['X-Trimmed-Height'] = String(result.trimmedPx);
      }
      if (result.autoBw) {
        headers['X-Auto-BW'] = '1';
      }
      if (result.bypassed) {
        headers['X-Proxy-Bypass'] = result.tierLabel;
      }

      if (wantTr && result.translation) {
        serverStats.translationsTotal++;
        const trStatus = result.translation.status || 'error';
        headers['X-Translation-Status'] = trStatus;
        if (trStatus === 'arabic') {
          serverStats.translationsArabicSkipped++;
        } else if (trStatus === 'ok' || trStatus === 'empty') {
          serverStats.translationsSuccess++;
          if (trStatus === 'ok') {
            const trId = crypto.randomBytes(12).toString('hex');
            const jsonBuf = Buffer.from(JSON.stringify(result.translation), 'utf8');
            const gzipBuf = jsonBuf.length > 512 ? await gzipAsync(jsonBuf) : null;
            responseCache.set(`tr:${trId}`, { jsonBuf, gzipBuf }, jsonBuf.length + (gzipBuf?.length || 0), TR_CACHE_TTL_MS);
            headers['X-Translation-Id'] = trId;
          }
        } else {
          serverStats.translationsFailed++;
        }
      }

      if (coverCacheKey && result.buffer.length <= 256 * 1024) {
        responseCache.set(coverCacheKey, { buffer: result.buffer, headers }, result.buffer.length, COVER_CACHE_TTL_MS);
      }

      res.writeHead(200, headers);
      res.end(result.buffer);
    } catch (err) {
      serverStats.requestsFailed++;
      const status = err instanceof HttpError ? err.status : 502;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message || 'Proxy compression failed' }));
    }
    return;
  }

  // Streaming Turbo-CBZ chapter bundler endpoint (O(1) RAM per page for 512MB Render Free)
  if (req.method === 'POST' && path === '/chapter-bundle') {
    serverStats.requestsTotal++;
    try {
      const body = await readJsonBody(req);
      const pages = Array.isArray(body?.pages) ? body.pages : [];
      if (pages.length === 0 || pages.length > 300) {
        throw new HttpError(400, 'pages array must contain between 1 and 300 entries');
      }

      const digitCount = computeBundleDigitCount(pages, body?.totalPages);
      const wantTranslate = parseBoolFlag(body?.tr, false);
      const targetLang = String(body?.targetLang || 'ar').trim() || 'ar';
      let origTotal = 0;
      let compTotal = 0;
      let succeededPages = 0;
      let filesPacked = 0;
      let trSucceeded = 0;
      let trArabicSkipped = 0;
      let trFailed = 0;
      const pageSlices = {};
      const failedPages = [];
      let blockedFailures = 0;
      let earlyAbortBlocked = false;
      let clientAborted = false;
      const onClose = () => {
        if (!res.writableEnded) clientAborted = true;
      };
      if (typeof res.on === 'function') res.on('close', onClose);

      let archive = null;
      let archiveDone = null;
      const ensureArchiveStarted = () => {
        if (archive) return;
        res.writeHead(200, {
          'Content-Type': 'application/zip',
          'X-Bundle-Mode': wantTranslate ? 'streaming-v2-tr' : 'streaming-v2',
        });
        archive = archiver('zip', { store: true });
        archive.pipe(res);
        archiveDone = new Promise((resolve, reject) => {
          if (typeof res.on === 'function') {
            res.on('finish', resolve);
            res.on('close', resolve);
            res.on('error', reject);
          } else {
            archive.on('end', resolve);
          }
          archive.on('error', reject);
        });
        // Prevent unhandled rejection if client aborts before archiveDone is awaited
        archiveDone.catch(() => {});
      };

      try {
        // Process at most 2 pages concurrently and stream each page's slices immediately into ZIP
        await runWithConcurrency(pages, 2, async (p) => {
          if (clientAborted || earlyAbortBlocked) return;
          const idx = Number(p.index);
          if (!Number.isInteger(idx) || idx < 0 || !p.url) {
            failedPages.push({ index: p.index, url: p.url, error: 'Invalid page descriptor' });
            return;
          }
          const prefix = String(idx).padStart(digitCount, '0');
          try {
            const { buffer: origBuf, magic } = await safeFetchImageBuffer(p.url, {
              referer: p.referer,
              userAgent: p.userAgent,
            });
            if (clientAborted) return;
            const bundleOpts = wantTranslate
              ? {
                  ...body,
                  tr: true,
                  onSliceTranslate: (sliceRaw, sliceInfo) =>
                    translateRawImageWithLens(sliceRaw, sliceInfo, { targetLang }),
                }
              : body;
            const slices = await withSharpSlot(() => compressAndSliceForBundle(origBuf, magic, prefix, bundleOpts));
            if (clientAborted) return;
            if (!Array.isArray(slices) || slices.length === 0) {
              failedPages.push({ index: idx, url: p.url, error: 'Empty compressed slice output' });
              return;
            }
            ensureArchiveStarted();
            let sliceBytes = 0;
            for (const s of slices) {
              sliceBytes += s.buffer.length;
              archive.append(s.buffer, { name: s.filename });
              filesPacked++;
              if (wantTranslate && s.translation) {
                serverStats.translationsTotal++;
                const st = s.translation.status || 'error';
                if (st === 'ok' || st === 'arabic' || st === 'empty') {
                  if (st === 'arabic') {
                    trArabicSkipped++;
                    serverStats.translationsArabicSkipped++;
                  } else {
                    trSucceeded++;
                    serverStats.translationsSuccess++;
                  }
                  archive.append(Buffer.from(JSON.stringify(s.translation), 'utf8'), {
                    name: `_tr/${s.filename}.json`,
                  });
                } else {
                  trFailed++;
                  serverStats.translationsFailed++;
                }
              }
            }
            pageSlices[prefix] = slices.length;
            origTotal += origBuf.length;
            compTotal += sliceBytes;
            succeededPages++;
          } catch (err) {
            const status = err instanceof HttpError ? err.status : 0;
            if (status === 403 || status === 429) {
              blockedFailures++;
            }
            failedPages.push({ index: idx, url: p.url, error: err.message || 'Fetch failed' });
            if (succeededPages === 0 && blockedFailures >= 6 && failedPages.length === blockedFailures) {
              earlyAbortBlocked = true;
            }
          }
        });

        if (clientAborted) {
          if (archive) archive.abort();
        } else if (succeededPages === 0 || !archive) {
          // Never return HTTP 200 when zero pages succeeded so the client trips cooldown immediately
          serverStats.requestsFailed++;
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                error: 'All chapter pages failed to fetch',
                succeededPages: 0,
                failedPages,
              }),
            );
          } else if (!res.writableEnded) {
            res.end();
          }
          return;
        } else {
          archive.append(
            JSON.stringify({
              originalBytes: origTotal,
              compressedBytes: compTotal,
              savedBytes: Math.max(0, origTotal - compTotal),
              succeededPages,
              succeededCount: filesPacked,
              pageSlices,
              failedPages,
              ...(wantTranslate ? { trSucceeded, trArabicSkipped, trFailed } : {}),
            }),
            { name: '_bundle_meta.json' },
          );
          await archive.finalize();
          await archiveDone;
        }
      } finally {
        if (typeof res.off === 'function') res.off('close', onClose);
      }

      if (succeededPages > 0) {
        serverStats.requestsSuccess++;
        serverStats.bytesOriginalTotal += origTotal;
        serverStats.bytesCompressedTotal += compTotal;
      } else {
        serverStats.requestsFailed++;
      }
    } catch (err) {
      serverStats.requestsFailed++;
      if (!res.headersSent) {
        const status = err instanceof HttpError ? err.status : 502;
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message || 'Chapter bundle failed' }));
      } else if (!res.writableEnded) {
        // Destroy socket on mid-bundle error so client NEVER mistakes a truncated ZIP for clean EOF
        res.destroy(err instanceof Error ? err : new Error('Chapter bundle stream interrupted'));
      }
    }
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
}

const server = http.createServer(handleRequest);

import { pathToFileURL } from 'node:url';

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain && process.env.NODE_ENV !== 'test') {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`komikku-smart-proxy listening on port ${PORT}`);
  });
}

export { server, compressImageBuffer, compressAndSliceForBundle };
