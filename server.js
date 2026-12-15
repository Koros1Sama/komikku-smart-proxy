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
import {
  DebugReportStore,
  MAX_DEBUG_REPORT_BYTES,
  scrubSensitiveText,
} from './debug-store.js';

const gzipAsync = promisify(zlib.gzip);
const gunzipAsync = promisify(zlib.gunzip);
const brotliDecompressAsync = promisify(zlib.brotliDecompress);
const inflateAsync = promisify(zlib.inflate);
const inflateRawAsync = promisify(zlib.inflateRaw);

const PORT = Number(process.env.PORT || 7860);
const PROXY_KEY = (process.env.PROXY_KEY || '').trim();
const KOROTOMI_RELEASE_REPO = (process.env.KOROTOMI_RELEASE_REPO || 'Koros1Sama/korotomi-releases').trim();
const KOROTOMI_RELEASES_PUBLIC_WEB = (
  process.env.KOROTOMI_RELEASES_PUBLIC_WEB || 'https://github.com/Koros1Sama/korotomi-releases'
).trim().replace(/\/+$/, '');
const KOROTOMI_RELEASE_GH_TOKEN = (process.env.KOROTOMI_RELEASE_GH_TOKEN || '').trim();
const LEGACY_DEFAULT_UPDATE_KEY = 'krtm_upd_9f4b2a7e8c1d5036e9a4f2c7b8103d5e';
const STRICT_UPDATE_KEY_ENV = /^(1|true|yes)$/i.test((process.env.STRICT_UPDATE_KEY_ENV || '').trim());
const KOROTOMI_UPDATE_KEYS = (() => {
  const fromList = (process.env.KOROTOMI_UPDATE_KEYS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const single = (process.env.KOROTOMI_UPDATE_KEY || '').trim();
  const combined = [...new Set([...fromList, ...(single ? [single] : [])])];
  if (combined.length > 0) return combined;
  if (STRICT_UPDATE_KEY_ENV) return [];
  // Keep existing Korotomi APKs updating cleanly until KOROTOMI_UPDATE_KEY(S) is rotated via env
  return [LEGACY_DEFAULT_UPDATE_KEY];
})();
const KOROTOMI_UPDATE_KEY = KOROTOMI_UPDATE_KEYS[0] || '';
const PUBLIC_BASE_URL = (() => {
  const raw = (process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || '').trim().replace(/\/+$/, '');
  if (!raw) return '';
  try {
    const u = new URL(raw);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? `${u.protocol}//${u.host}` : '';
  } catch {
    return '';
  }
})();
const RELEASE_CACHE_TTL_MS = 5 * 60 * 1000;
const RELEASE_REFRESH_COOLDOWN_MS = 60 * 1000;
let releaseCacheEntry = { data: null, expiresAt: 0, lastForcedRefreshAt: 0 };
const MAX_INFLIGHT_FETCH = Math.max(1, Number(process.env.MAX_INFLIGHT_FETCH || 12));
export const MAX_INFLIGHT_COMPRESS = Math.max(1, Number(process.env.MAX_INFLIGHT_COMPRESS || 2));
const MAX_QUEUED_COMPRESS = Math.max(4, Number(process.env.MAX_QUEUED_COMPRESS || 24));
const COMPRESS_QUEUE_TIMEOUT_MS = Math.max(1000, Number(process.env.COMPRESS_QUEUE_TIMEOUT_MS || 14000));
const MAX_CONCURRENT_BUNDLES = Math.max(1, Number(process.env.MAX_CONCURRENT_BUNDLES || 1));
const BUNDLE_PAGE_CONCURRENCY = Math.max(1, Number(process.env.BUNDLE_PAGE_CONCURRENCY || 1));
const MAX_CONCURRENT_APK_STREAMS = Math.max(1, Number(process.env.MAX_CONCURRENT_APK_STREAMS || 2));
let inflightFetchCount = 0;
let inflightCompressCount = 0;
const compressWaiters = [];
let inflightBundleCount = 0;
let inflightApkStreamCount = 0;
const MAX_DOWNLOAD_BYTES = Number(process.env.MAX_DOWNLOAD_BYTES || 20 * 1024 * 1024); // 20 MB cap
const MAX_FETCH_BYTES = Number(process.env.MAX_FETCH_BYTES || 8 * 1024 * 1024); // 8 MB cap for HTML/JSON bridge
const FETCH_TIMEOUT_MS = Number(process.env.FETCH_TIMEOUT_MS || 15000);
const BUNDLE_PAGE_FETCH_DEADLINE_MS = Math.max(8000, Number(process.env.BUNDLE_PAGE_FETCH_DEADLINE_MS || 22000));
const MAX_REDIRECTS = 5;
const CACHE_MAX_BYTES = Number(process.env.CACHE_MAX_BYTES || 12 * 1024 * 1024); // 12 MB RAM LRU cache
const MEMORY_SOFT_LIMIT_MB = Math.max(64, Number(process.env.MEMORY_SOFT_LIMIT_MB || 300));
const MEMORY_HARD_LIMIT_MB = Math.max(MEMORY_SOFT_LIMIT_MB + 32, Number(process.env.MEMORY_HARD_LIMIT_MB || 380));
const COVER_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours for compressed covers
const HTML_CACHE_TTL_MS = 3 * 60 * 1000; // 3 minutes for catalog/chapter HTML/JSON
const TR_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes for /compress -> /tr/:id side-channel overlays
const DEFAULT_UA =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36';

// Persistent Keep-Alive pools eliminate repeated TLS handshakes on slow origins
const httpKeepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 32, maxFreeSockets: 16 });
const httpsKeepAliveAgent = new https.Agent({ keepAlive: true, maxSockets: 32, maxFreeSockets: 16 });

// Keep libvips memory strictly bounded on 512MB / 0.1-vCPU Render Free containers:
// sharp.cache(false) prevents libvips retaining dead tile buffers across unique manga pages,
// and concurrency(1) + SHARP_MAX_CONCURRENT=1 halves peak native libaom/libvips RAM spikes.
sharp.concurrency(Math.max(1, Number(process.env.SHARP_THREADS || 1)));
sharp.cache(false);

// Global semaphore bounding concurrent sharp image encodes across all requests (prevents 512MB OOM)
const SHARP_MAX_CONCURRENT = Math.max(1, Number(process.env.SHARP_MAX_CONCURRENT || 1));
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

function acquireCompressSlot(res) {
  if (res?.destroyed || res?.writableEnded) {
    return Promise.resolve(null);
  }
  if (inflightCompressCount < MAX_INFLIGHT_COMPRESS) {
    inflightCompressCount++;
    return Promise.resolve(true);
  }
  if (compressWaiters.length >= MAX_QUEUED_COMPRESS) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    let settled = false;
    const cleanupListener = () => {
      if (typeof res?.off === 'function') res.off('close', onClose);
    };
    const waiter = {
      grant() {
        if (settled) return false;
        settled = true;
        clearTimeout(timer);
        cleanupListener();
        if (res?.destroyed || res?.writableEnded) {
          resolve(null);
          return false;
        }
        inflightCompressCount++;
        resolve(true);
        return true;
      },
    };
    const removeWaiter = () => {
      const idx = compressWaiters.indexOf(waiter);
      if (idx !== -1) compressWaiters.splice(idx, 1);
    };
    const onClose = () => {
      if (settled || res?.writableEnded) return;
      settled = true;
      clearTimeout(timer);
      removeWaiter();
      resolve(null);
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanupListener();
      removeWaiter();
      resolve(false);
    }, COMPRESS_QUEUE_TIMEOUT_MS);
    if (typeof res?.on === 'function') res.on('close', onClose);
    compressWaiters.push(waiter);
  });
}

function releaseCompressSlot() {
  inflightCompressCount = Math.max(0, inflightCompressCount - 1);
  while (inflightCompressCount < MAX_INFLIGHT_COMPRESS && compressWaiters.length > 0) {
    const next = compressWaiters.shift();
    if (next && next.grant()) break;
  }
}

/**
 * Node 20+ autoSelectFamily-compatible custom lookup function.
 * Supports both opts.all === true (returns [{ address, family }]) and legacy single-address callback.
 */
export function createPinnedLookup(resolved) {
  const list = Array.isArray(resolved?.addresses) && resolved.addresses.length > 0
    ? resolved.addresses.map((e) => ({ address: e.address, family: e.family }))
    : [{ address: resolved.address, family: resolved.family }];
  const primary = list[0];
  return (_host, opts, cb) => {
    const callback = typeof opts === 'function' ? opts : cb;
    if (opts && typeof opts === 'object' && opts.all) {
      return callback(null, list.map((e) => ({ address: e.address, family: e.family })));
    }
    return callback(null, primary.address, primary.family);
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
      lower === 'origin' ||
      lower === 'x-api-key' ||
      lower === 'x-auth-token' ||
      lower === 'x-csrf-token' ||
      lower === 'x-xsrf-token'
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

  clear() {
    this.map.clear();
    this.totalBytes = 0;
  }
}

const responseCache = new ByteLruCache(CACHE_MAX_BYTES);
const debugReportStore = new DebugReportStore();

export function evaluateMemoryPressure(
  rssBytes,
  limits = { softLimitMb: MEMORY_SOFT_LIMIT_MB, hardLimitMb: MEMORY_HARD_LIMIT_MB },
) {
  const rssMb = rssBytes / (1024 * 1024);
  if (rssMb >= limits.hardLimitMb) return 'reject';
  if (rssMb >= limits.softLimitMb) return 'evict';
  return 'ok';
}

function evictCacheIfUnderMemoryPressure() {
  const state = evaluateMemoryPressure(process.memoryUsage().rss);
  if (state !== 'ok' && responseCache.map.size > 0) {
    responseCache.clear();
  }
  return state;
}

function admitUnderMemoryBudget(res) {
  const state = evictCacheIfUnderMemoryPressure();
  if (state !== 'reject') return true;
  serverStats.memoryPressureRejects++;
  if (res && !res.headersSent) {
    res.writeHead(503, {
      'Content-Type': 'application/json',
      'Retry-After': '4',
      'X-Proxy-Busy': '1',
    });
    res.end(JSON.stringify({ error: 'Proxy under high memory pressure; retry shortly' }));
  }
  return false;
}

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
        const now = Date.now();
        const waitMs = Math.max(0, this.minIntervalMs - (now - state.lastStartMs));
        state.active++;
        // Reserve pacing slot synchronously BEFORE setTimeout so simultaneous callers stagger cleanly!
        state.lastStartMs = now + waitMs;
        if (waitMs > 0) {
          setTimeout(resolve, waitMs);
        } else {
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
function recordHost429Cooldown(hostname) {
  const now = Date.now();
  if (host429CooldownUntil.size >= 128) {
    for (const [k, exp] of host429CooldownUntil.entries()) {
      if (exp <= now) host429CooldownUntil.delete(k);
    }
    while (host429CooldownUntil.size >= 256) {
      const oldest = host429CooldownUntil.keys().next().value;
      if (oldest === undefined) break;
      host429CooldownUntil.delete(oldest);
    }
  }
  host429CooldownUntil.set(hostname.toLowerCase(), now + HOST_429_COOLDOWN_MS);
}
const inFlightPrefetches = new Set();

const serverStats = {
  startedAt: Date.now(),
  requestsTotal: 0,
  requestsSuccess: 0,
  requestsFailed: 0,
  cacheHits: 0,
  speculativePrefetches: 0,
  rateLimit429Count: 0,
  memoryPressureRejects: 0,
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

function getHeaderCI(headersObj, targetLower) {
  if (!headersObj || typeof headersObj !== 'object') return '';
  for (const [k, v] of Object.entries(headersObj)) {
    if (k.toLowerCase() === targetLower) return String(v ?? '');
  }
  return '';
}

function isBinaryMimeType(contentType) {
  const ct = String(contentType || '').toLowerCase().split(';')[0].trim();
  return (
    ct.startsWith('image/') ||
    ct.startsWith('video/') ||
    ct.startsWith('audio/') ||
    ct === 'application/zip' ||
    ct === 'application/octet-stream' ||
    ct === 'application/vnd.android.package-archive'
  );
}

/**
 * Shared header-aware cache key for /fetch and speculative pagination prefetch.
 * Returns null whenever request carries auth/cookie/CSRF/no-cache headers so private
 * responses are never cached or prefetched, and separates HTML vs JSON/AJAX responses.
 */
export function buildFetchCacheKey(targetUrl, forwardHeaders = {}) {
  for (const rawKey of Object.keys(forwardHeaders || {})) {
    const lk = rawKey.toLowerCase();
    if (
      lk === 'authorization' ||
      lk === 'cookie' ||
      lk === 'proxy-authorization' ||
      lk === 'x-api-key' ||
      lk === 'x-auth-token' ||
      lk === 'x-csrf-token' ||
      lk === 'x-xsrf-token'
    ) {
      return null;
    }
  }
  if (getHeaderCI(forwardHeaders, 'cache-control').toLowerCase().includes('no-cache')) {
    return null;
  }
  const accept = getHeaderCI(forwardHeaders, 'accept').slice(0, 80);
  const xrw = getHeaderCI(forwardHeaders, 'x-requested-with').slice(0, 40);
  const ref = getHeaderCI(forwardHeaders, 'referer').slice(0, 120);
  return `fetch:${targetUrl}|a=${accept}|x=${xrw}|r=${ref}`;
}

function schedulePolitePaginationPrefetch(baseUrl, bodyBuffer, contentType, forwardHeaders) {
  const ct = String(contentType || '').toLowerCase();
  if (!ct.includes('html') && !ct.includes('json')) return;
  if (!bodyBuffer || bodyBuffer.length === 0 || bodyBuffer.length > 512 * 1024) return;
  if (!buildFetchCacheKey(baseUrl, forwardHeaders)) return;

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
      const cacheKey = buildFetchCacheKey(nextUrl, forwardHeaders);
      if (!cacheKey || responseCache.get(cacheKey) || inFlightPrefetches.has(cacheKey)) continue;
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
        if (
          res.status === 200 &&
          res.setCookies.length === 0 &&
          !isBinaryMimeType(res.contentType) &&
          res.body.length <= 512 * 1024
        ) {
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

function parseIpv6Hextets(ip) {
  let work = ip;
  // Convert embedded trailing IPv4 (e.g. ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1) to 2 hextets
  const lastColon = work.lastIndexOf(':');
  if (lastColon !== -1 && work.slice(lastColon + 1).includes('.')) {
    const v4 = work.slice(lastColon + 1);
    if (!net.isIPv4(v4)) return null;
    const p = v4.split('.').map(Number);
    const hi = ((p[0] << 8) | p[1]).toString(16);
    const lo = ((p[2] << 8) | p[3]).toString(16);
    work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = work.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || missing < 0) return null;
  const full = [...left, ...Array(missing).fill('0'), ...right];
  if (full.length !== 8) return null;
  const hextets = full.map((h) => parseInt(h, 16));
  if (hextets.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return hextets;
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, CGNAT, multicast, or unspecified range (SSRF defense).
 */
export function isPrivateOrReservedIp(rawIp) {
  if (!rawIp) return true;
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);

  // Strip IPv6 zone ID if present (e.g. fe80::1%eth0)
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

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
    const h = parseIpv6Hextets(ip);
    if (!h) return true;
    const allZeroPrefix5 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
    // :: (unspecified), ::1 (loopback), ::/96 (IPv4-compatible)
    if (allZeroPrefix5 && h[5] === 0) {
      if (h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
      const v4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
      return isPrivateOrReservedIp(v4);
    }
    // ::ffff:0:0/96 (IPv4-mapped — catches both ::ffff:127.0.0.1 and 0:0:0:0:0:ffff:7f00:1)
    if (allZeroPrefix5 && h[5] === 0xffff) {
      const v4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
      return isPrivateOrReservedIp(v4);
    }
    if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((h[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // 2001:db8::/32 documentation
    return false;
  }

  return true;
}

/**
 * Resolves a hostname and returns a verified public IP address, preventing DNS rebinding.
 */
async function resolveAndValidateHost(hostname) {
  const cleanHost = String(hostname || '').replace(/^\[|\]$/g, '');
  if (net.isIP(cleanHost)) {
    if (isPrivateOrReservedIp(cleanHost)) {
      throw new HttpError(403, 'Blocked private or reserved IP address');
    }
    return { address: cleanHost, family: net.isIPv6(cleanHost) ? 6 : 4 };
  }

  const results = await dns.promises.lookup(cleanHost, { all: true });
  if (!results || results.length === 0) {
    throw new HttpError(404, 'Origin hostname could not be resolved');
  }
  for (const entry of results) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new HttpError(403, 'Origin resolved to a private or reserved IP address');
    }
  }
  const sorted = [...results].sort((a, b) => a.family - b.family);
  return {
    address: sorted[0].address,
    family: sorted[0].family,
    addresses: sorted.map((e) => ({ address: e.address, family: e.family })),
  };
}

class HttpError extends Error {
  constructor(status, message, meta = null) {
    super(message);
    this.status = status;
    this.meta = meta;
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

export function validateUpstreamResponseCompleteness(
  complete,
  contentLengthHeader,
  actualBytes,
  method = 'GET',
  statusCode = 200,
) {
  if (!complete) {
    return 'Upstream response stream terminated prematurely';
  }
  if (statusCode === 204 || statusCode === 304) {
    return null;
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
async function safeFetchImageBuffer(targetUrl, { referer, userAgent, signal } = {}) {
  const safeRef = sanitizeReferer(referer);
  const safeUa = (userAgent || DEFAULT_UA).replace(/[\r\n]/g, ' ').slice(0, 300);

  let currentUrl = targetUrl;
  let currentRef = safeRef;

  for (let depth = 0; depth <= MAX_REDIRECTS; depth++) {
    if (signal?.aborted) throw new HttpError(499, 'Client aborted image fetch');
    const parsed = validateTargetUrl(currentUrl);
    const resolved = await resolveAndValidateHost(parsed.hostname);
    if (signal?.aborted) throw new HttpError(499, 'Client aborted image fetch');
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
        signal,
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
          const serverHdr = String(res.headers['server'] || '').toLowerCase();
          const cfRay = Boolean(res.headers['cf-ray'] || res.headers['cf-mitigated']);
          const isCfChallenge = (status === 403 || status === 503) && (cfRay || serverHdr.includes('cloudflare'));
          const mappedStatus = [403, 404, 410, 429].includes(status) ? status : 502;
          return doneReject(
            new HttpError(mappedStatus, `Upstream returned HTTP ${status}`, {
              upstreamStatus: status,
              isCfChallenge,
            }),
          );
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
            const headText = buffer.subarray(0, 512).toString('utf8').toLowerCase();
            const isCfChallenge =
              Boolean(res.headers['cf-ray'] || res.headers['cf-mitigated']) ||
              headText.includes('cloudflare') ||
              headText.includes('cf-browser-verification') ||
              headText.includes('challenge-platform');
            return doneReject(
              new HttpError(
                isCfChallenge ? 403 : 502,
                'Upstream response is not a valid raster image (possible HTML/CF challenge)',
                { upstreamStatus: status, isCfChallenge },
              ),
            );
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
  return timingSafeEqualStr(headerKey, PROXY_KEY) || timingSafeEqualStr(queryKey, PROXY_KEY);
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
  if (!enc || enc === 'identity' || buffer.length === 0) return buffer;
  const opts = { maxOutputLength: MAX_FETCH_BYTES };
  try {
    if (enc.includes('br')) return await brotliDecompressAsync(buffer, opts);
    if (enc.includes('gzip')) return await gunzipAsync(buffer, opts);
    if (enc.includes('deflate')) {
      try {
        return await inflateAsync(buffer, opts);
      } catch (deflateErr) {
        if (deflateErr && deflateErr.code === 'ERR_BUFFER_TOO_LARGE') throw deflateErr;
        return await inflateRawAsync(buffer, opts);
      }
    }
  } catch (err) {
    if (err && err.code === 'ERR_BUFFER_TOO_LARGE') {
      throw new HttpError(413, 'Decompressed upstream body exceeds size cap');
    }
    throw new HttpError(502, `Upstream ${enc} decompression failed`);
  }
  return buffer;
}

export function mergeSameOriginRedirectCookies(headersObj, setCookieList) {
  if (!Array.isArray(setCookieList) || setCookieList.length === 0) return headersObj;
  const next = { ...headersObj };
  const jar = new Map();
  for (const key of Object.keys(next)) {
    if (key.toLowerCase() === 'cookie') {
      const existing = String(next[key] || '');
      for (const pair of existing.split(';')) {
        const eq = pair.indexOf('=');
        if (eq > 0) {
          const name = pair.slice(0, eq).trim();
          const val = pair.slice(eq + 1).trim();
          if (name) jar.set(name, val);
        }
      }
      delete next[key];
    }
  }
  for (const rawCookie of setCookieList) {
    const parts = String(rawCookie || '').split(';');
    const first = parts[0] || '';
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const val = first.slice(eq + 1).trim();
    if (!name) continue;
    const expired = parts.slice(1).some((attr) => {
      const a = attr.trim().toLowerCase();
      return a === 'max-age=0' || a.startsWith('max-age=-');
    });
    if (expired) jar.delete(name);
    else jar.set(name, val);
  }
  if (jar.size > 0) {
    next['Cookie'] = Array.from(jar.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }
  return next;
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
    const hasBodyMethod =
      currentMethod === 'POST' ||
      currentMethod === 'PUT' ||
      currentMethod === 'PATCH' ||
      (currentMethod === 'DELETE' && Boolean(currentBody && currentBody.length > 0));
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
          recordHost429Cooldown(parsed.hostname);
        }
        const rawSetCookie = res.headers['set-cookie'];
        const hopCookies = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : typeof rawSetCookie === 'string'
            ? [rawSetCookie]
            : [];
        for (const c of hopCookies) {
          collectedCookies.push({ origin: parsed.origin, raw: c });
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
          let nextHeaders = sameOrigin
            ? mergeSameOriginRedirectCookies(reqHeaders, hopCookies)
            : stripSensitiveCrossOriginHeaders(reqHeaders);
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
            status,
          );
          if (completenessErr) {
            return reject(new HttpError(502, completenessErr));
          }
          const finalOrigin = parsed.origin;
          const scopedCookies = collectedCookies
            .filter((entry) => (typeof entry === 'string' ? true : entry.origin === finalOrigin))
            .map((entry) => (typeof entry === 'string' ? entry : entry.raw));
          resolve({
            status,
            contentType: res.headers['content-type'] || 'text/html; charset=utf-8',
            rawBody,
            contentEncoding: res.headers['content-encoding'],
            finalUrl: parsed.toString(),
            setCookies: scopedCookies,
            cfMitigated: res.headers['cf-mitigated'] || null,
            serverHeader: res.headers['server'] || null,
            retryAfter: res.headers['retry-after'] || null,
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
      cfMitigated: hop.cfMitigated,
      serverHeader: hop.serverHeader,
      retryAfter: hop.retryAfter,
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
  return KOROTOMI_UPDATE_KEYS.some((validKey) => timingSafeEqualStr(supplied, validKey));
}

export function sanitizeKorotomiReleases(rawReleases, publicOrigin, updateKey) {
  if (!Array.isArray(rawReleases)) return [];
  const encodedKey = encodeURIComponent(updateKey);
  return rawReleases
    .filter((rel) => rel && !rel.draft && typeof rel.tag_name === 'string')
    .map((rel) => {
      const rawAssets = Array.isArray(rel.assets) ? rel.assets : [];
      const apkAssets = rawAssets
        .filter((a) => a && typeof a.name === 'string' && a.name.toLowerCase().endsWith('.apk') && Number.isInteger(a.id))
        .map((a) => ({
          name: a.name,
          browser_download_url: `${publicOrigin}/korotomi-update/asset/${a.id}?k=${encodedKey}`,
        }));
      const shaAsset = rawAssets.find(
        (a) => a && typeof a.name === 'string' && a.name === 'SHA256SUMS.txt' && Number.isInteger(a.id),
      );
      return {
        tag_name: rel.tag_name,
        body: typeof rel.body === 'string' ? rel.body : '',
        html_url: `${KOROTOMI_RELEASES_PUBLIC_WEB}/releases/tag/${encodeURIComponent(rel.tag_name)}`,
        prerelease: Boolean(rel.prerelease),
        draft: false,
        assets: apkAssets,
        ...(shaAsset ? { sha256sums_url: `${publicOrigin}/korotomi-update/asset/${shaAsset.id}?k=${encodedKey}` } : {}),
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
  if (KOROTOMI_UPDATE_KEYS.length === 0) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Update gateway key not configured on server' }));
    return;
  }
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

  const publicOrigin =
    PUBLIC_BASE_URL ||
    (() => {
      const rawProto = (req.headers['x-forwarded-proto'] || 'https').toString().split(',')[0].trim().toLowerCase();
      const proto = rawProto === 'http' || rawProto === 'https' ? rawProto : 'https';
      const rawHost = (req.headers.host || 'komikku-smart-proxy.onrender.com')
        .toString()
        .split(',')[0]
        .trim();
      const host = /^[a-z0-9.-]+(?::\d{1,5})?$/i.test(rawHost) ? rawHost : 'komikku-smart-proxy.onrender.com';
      return `${proto}://${host}`;
    })();
  const suppliedKey = (req.headers['x-korotomi-update-key'] || parsedUrl.searchParams.get('k') || '')
    .toString()
    .trim();

  if (path === '/korotomi-update/releases' || path === '/korotomi-update/latest') {
    try {
      const now = Date.now();
      const wantsRefresh = parsedUrl.searchParams.get('refresh') === '1';
      const allowForceRefresh =
        wantsRefresh && now - releaseCacheEntry.lastForcedRefreshAt >= RELEASE_REFRESH_COOLDOWN_MS;
      let rawReleases = !allowForceRefresh && releaseCacheEntry.data && now < releaseCacheEntry.expiresAt
        ? releaseCacheEntry.data
        : null;
      if (!rawReleases) {
        rawReleases = await fetchGithubApiJson(`/repos/${KOROTOMI_RELEASE_REPO}/releases?per_page=10`);
        releaseCacheEntry = {
          data: rawReleases,
          expiresAt: Date.now() + RELEASE_CACHE_TTL_MS,
          lastForcedRefreshAt: allowForceRefresh ? Date.now() : releaseCacheEntry.lastForcedRefreshAt,
        };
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

      if (inflightApkStreamCount >= MAX_CONCURRENT_APK_STREAMS) {
        res.writeHead(503, { 'Content-Type': 'application/json', 'Retry-After': '10' });
        res.end(JSON.stringify({ error: 'Too many concurrent APK streams; retry shortly' }));
        return;
      }
      inflightApkStreamCount++;
      try {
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
      } finally {
        inflightApkStreamCount = Math.max(0, inflightApkStreamCount - 1);
      }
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

async function handleKorotomiDebugRequest(req, res, parsedUrl, path) {
  if (req.method === 'POST' && path === '/korotomi-debug/report') {
    if (KOROTOMI_UPDATE_KEYS.length === 0) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Debug report endpoint key not configured' }));
      return;
    }
    if (!checkKorotomiUpdateAuth(req, parsedUrl)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized debug client' }));
      return;
    }
    const body = await readJsonBody(req, MAX_DEBUG_REPORT_BYTES);
    const ingested = debugReportStore.ingest(body);
    if (ingested.rateLimited) {
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
      res.end(JSON.stringify({ error: 'Debug report rate limit exceeded; try later' }));
      return;
    }
    res.writeHead(201, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(
      JSON.stringify({
        ok: true,
        id: ingested.id,
        receivedAt: ingested.receivedAt,
      }),
    );
    return;
  }

  // Admin read/clear endpoints require private owner PROXY_KEY (never readable with embedded APK update key!)
  if (!checkAuth(req, parsedUrl)) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unauthorized: owner PROXY_KEY required to read debug reports' }));
    return;
  }

  if (req.method === 'GET' && path === '/korotomi-debug/reports') {
    const reports = debugReportStore.list({
      limit: parsedUrl.searchParams.get('limit'),
      category: parsedUrl.searchParams.get('category'),
      mode: parsedUrl.searchParams.get('mode'),
      install: parsedUrl.searchParams.get('install'),
      full: parseBoolFlag(parsedUrl.searchParams.get('full'), false),
    });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ count: reports.length, store: debugReportStore.stats(), reports }));
    return;
  }

  const singleMatch = /^\/korotomi-debug\/reports\/(DBG-[A-F0-9]{6})$/i.exec(path);
  if (req.method === 'GET' && singleMatch) {
    const found = debugReportStore.get(singleMatch[1]);
    if (!found) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Debug report not found or evicted' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(found));
    return;
  }

  if (req.method === 'DELETE' && path === '/korotomi-debug/reports') {
    debugReportStore.clear();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, cleared: true }));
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

  if (path.startsWith('/korotomi-debug/')) {
    await handleKorotomiDebugRequest(req, res, parsedUrl, path);
    return;
  }

  if (req.method === 'GET' && path === '/health') {
    const wantsAuthVerify =
      parsedUrl.searchParams.get('verify') === '1' || Boolean(req.headers['x-proxy-key']);
    const isAuthenticated = checkAuth(req, parsedUrl);
    if (wantsAuthVerify && !isAuthenticated) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid proxy key' }));
      return;
    }

    // Hide internal RSS/cache/telemetry stats from unauthenticated /health probes when PROXY_KEY is active
    if (PROXY_KEY && !isAuthenticated) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', authRequired: true }));
      return;
    }

    const mem = process.memoryUsage();
    const toMb = (bytes) => Number((bytes / (1024 * 1024)).toFixed(1));
    const hasCjpegli = Boolean(await detectCjpegliBinary());
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        status: 'ok',
        service: 'komikku-smart-proxy',
        version: '2.8.0',
        engine: hasCjpegli ? 'sharp/libvips + google/jpegli' : 'sharp/libvips',
        allocator: String(process.env.LD_PRELOAD || '').includes('jemalloc') ? 'jemalloc' : 'default',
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
          'oom-guard-jemalloc',
          'remote-debug-telemetry',
        ],
        authRequired: Boolean(PROXY_KEY),
        uptimeSec: Math.round((Date.now() - serverStats.startedAt) / 1000),
        memoryMb: Math.round(mem.rss / (1024 * 1024)),
        memoryDetail: {
          rssMb: toMb(mem.rss),
          heapUsedMb: toMb(mem.heapUsed),
          externalMb: toMb(mem.external),
          arrayBuffersMb: toMb(mem.arrayBuffers),
          softLimitMb: MEMORY_SOFT_LIMIT_MB,
          hardLimitMb: MEMORY_HARD_LIMIT_MB,
        },
        cache: {
          entries: responseCache.map.size,
          usedMb: Number((responseCache.totalBytes / (1024 * 1024)).toFixed(2)),
          maxMb: Math.round(CACHE_MAX_BYTES / (1024 * 1024)),
          hits: serverStats.cacheHits,
        },
        debugReports: debugReportStore.stats(),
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
    if (inflightFetchCount >= MAX_INFLIGHT_FETCH) {
      res.writeHead(503, {
        'Content-Type': 'application/json',
        'Retry-After': '2',
        'X-Proxy-Busy': '1',
      });
      res.end(JSON.stringify({ error: 'Bridge busy; retry shortly' }));
      return;
    }
    inflightFetchCount++;

    try {
      const targetMethod = (req.headers['x-target-method'] || parsedUrl.searchParams.get('method') || 'GET')
        .toString()
        .toUpperCase();
      const isBodyMethod =
        targetMethod === 'POST' || targetMethod === 'PUT' || targetMethod === 'PATCH' || targetMethod === 'DELETE';
      const forwardHeaders = parseForwardedHeaders(
        req.headers['x-target-headers'],
        parsedUrl.searchParams.get('ref') || req.headers['x-target-referer'],
        parsedUrl.searchParams.get('ua') || req.headers['user-agent'],
        isBodyMethod ? req.headers['content-type'] : null,
      );
      const reqBody = req.method === 'POST' ? await readRawBody(req) : null;
      const clientAcceptsGzip = String(req.headers['accept-encoding'] || '').includes('gzip');
      const fetchCacheKey = targetMethod === 'GET' ? buildFetchCacheKey(targetUrl, forwardHeaders) : null;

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
          !isBinaryMimeType(upstream.contentType) &&
          upstream.body.length <= 512 * 1024
        ) {
          responseCache.set(fetchCacheKey, upstream, upstream.body.length, HTML_CACHE_TTL_MS);
          schedulePolitePaginationPrefetch(targetUrl, upstream.body, upstream.contentType, forwardHeaders);
        }
      }

      // Never gzip already-compressed binary media (preserves exact Content-Length on Android + saves CPU!)
      const shouldGzip = clientAcceptsGzip && !isBinaryMimeType(upstream.contentType) && upstream.body.length > 512;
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
      if (upstream.cfMitigated) {
        resHeaders['cf-mitigated'] = String(upstream.cfMitigated);
        resHeaders['X-Upstream-Challenge'] = 'cf';
      }
      if (upstream.serverHeader) {
        resHeaders['X-Upstream-Server'] = String(upstream.serverHeader);
      }
      if (upstream.retryAfter) {
        resHeaders['Retry-After'] = String(upstream.retryAfter);
      }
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
      res.writeHead(status, {
        'Content-Type': 'application/json',
        'X-Proxy-Bridge': 'komikku-v2',
        'X-Upstream-Error': '1',
      });
      res.end(JSON.stringify({ error: err.message || 'Zero-VPN bridge fetch failed' }));
    } finally {
      inflightFetchCount = Math.max(0, inflightFetchCount - 1);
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
      const noCacheFlag = parseBoolFlag(parsedUrl.searchParams.get('nocache'), false);
      const isCoverRequest = !wantTr && !noCacheFlag && Number(wParam) > 0 && Number(wParam) <= 480;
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

      if (!admitUnderMemoryBudget(res)) {
        return;
      }

      const slotResult = await acquireCompressSlot(res);
      if (slotResult === null) {
        return; // Client disconnected while queued
      }
      if (!slotResult) {
        res.writeHead(503, {
          'Content-Type': 'application/json',
          'Retry-After': '3',
          'X-Proxy-Busy': '1',
        });
        res.end(JSON.stringify({ error: 'Proxy busy; retry shortly' }));
        return;
      }

      let origSize = 0;
      let result;
      const compressAbortController = new AbortController();
      let clientAborted = false;
      const onCompressClose = () => {
        if (!res.writableEnded) {
          clientAborted = true;
          compressAbortController.abort();
        }
      };
      if (typeof res.on === 'function') res.on('close', onCompressClose);
      try {
        const fetched = await safeFetchImageBuffer(targetUrl, {
          referer,
          userAgent,
          signal: compressAbortController.signal,
        });
        if (clientAborted) return;
        let origBuf = fetched.buffer;
        origSize = origBuf.length;
        // Pass withSharpSlot into pipeline.js so ONLY Sharp decode/encode holds CPU slots (never Lens HTTP I/O!)
        result = await compressImageBuffer(origBuf, fetched.magic, {
          w: wParam,
          q: qParam,
          jpg: jpgParam,
          bw: bwParam,
          fmt: fmtParam,
          trim: parsedUrl.searchParams.get('trim'),
          autobw: parsedUrl.searchParams.get('autobw'),
          adaptive: parsedUrl.searchParams.get('adaptive'),
          runCpuSlot: withSharpSlot,
          onPreQuantized: wantTr
            ? (rawPixels, info, signal) => {
                const combinedSignal =
                  typeof AbortSignal.any === 'function' && signal
                    ? AbortSignal.any([signal, compressAbortController.signal])
                    : compressAbortController.signal;
                return translateRawImageWithLens(rawPixels, info, {
                  targetLang,
                  signal: combinedSignal,
                  runCpuSlot: withSharpSlot,
                });
              }
            : null,
        });
        origBuf = null;
        if (clientAborted) return;
      } finally {
        if (typeof res.off === 'function') res.off('close', onCompressClose);
        releaseCompressSlot();
      }

      const saved = Math.max(0, origSize - result.buffer.length);
      serverStats.requestsSuccess++;
      serverStats.bytesOriginalTotal += origSize;
      serverStats.bytesCompressedTotal += result.buffer.length;

      const headers = {
        'Content-Type': result.contentType,
        'Content-Length': result.buffer.length,
        'X-Content-Type-Options': 'nosniff',
        'X-Original-Size': String(origSize),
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

      if (wantTr && result.translationSkippedTooTall) {
        headers['X-Translation-Status'] = 'skipped-too-tall';
      } else if (wantTr && result.translation) {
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
      const errHeaders = { 'Content-Type': 'application/json' };
      if (err instanceof HttpError && err.meta?.upstreamStatus) {
        errHeaders['X-Upstream-Status'] = String(err.meta.upstreamStatus);
      }
      if (err instanceof HttpError && err.meta?.isCfChallenge) {
        errHeaders['X-Upstream-Challenge'] = 'cf';
      }
      res.writeHead(status, errHeaders);
      res.end(JSON.stringify({ error: err.message || 'Proxy compression failed' }));
    }
    return;
  }

  // Streaming Turbo-CBZ chapter bundler endpoint (O(1) RAM per slice for 512MB Render Free)
  if (req.method === 'POST' && path === '/chapter-bundle') {
    serverStats.requestsTotal++;
    if (!admitUnderMemoryBudget(res)) {
      return;
    }
    if (inflightBundleCount >= MAX_CONCURRENT_BUNDLES) {
      res.writeHead(503, {
        'Content-Type': 'application/json',
        'Retry-After': '5',
        'X-Proxy-Busy': '1',
      });
      res.end(JSON.stringify({ error: 'Another chapter bundle is in progress; retry shortly' }));
      return;
    }
    inflightBundleCount++;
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
      const bundleAbortController = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) {
          clientAborted = true;
          bundleAbortController.abort();
        }
      };
      if (typeof res.on === 'function') res.on('close', onClose);

      let archive = null;
      let archiveDone = null;
      let appendChain = Promise.resolve();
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

      // Serialized backpressure helper: waits for archiver to emit matching 'entry' AND honors res.writableNeedDrain
      const appendWithBackpressure = (buf, opts) => {
        const task = appendChain.then(async () => {
          if (clientAborted || !archive) return;
          await new Promise((resolve, reject) => {
            let done = false;
            const cleanup = () => {
              archive.off('entry', onEntry);
              archive.off('error', onErr);
              if (typeof res.off === 'function') {
                res.off('close', onAbort);
                res.off('error', onErr);
              }
            };
            const finish = (err) => {
              if (done) return;
              done = true;
              cleanup();
              if (err) reject(err);
              else resolve();
            };
            const onEntry = (entryData) => {
              if (entryData?.name === opts.name) finish();
            };
            const onAbort = () => finish();
            const onErr = (err) => finish(err);
            archive.on('entry', onEntry);
            archive.on('error', onErr);
            if (typeof res.on === 'function') {
              res.on('close', onAbort);
              res.on('error', onErr);
            }
            archive.append(buf, opts);
          });
          if (
            !clientAborted &&
            !res.destroyed &&
            res.writableNeedDrain === true &&
            typeof res.once === 'function'
          ) {
            await new Promise((resolve, reject) => {
              let done = false;
              const cleanup = () => {
                if (typeof res.off === 'function') {
                  res.off('drain', onDrain);
                  res.off('close', onDrain);
                  res.off('error', onErr);
                }
                archive?.off('error', onErr);
              };
              const onDrain = () => {
                if (done) return;
                done = true;
                cleanup();
                resolve();
              };
              const onErr = (err) => {
                if (done) return;
                done = true;
                cleanup();
                reject(err);
              };
              res.once('drain', onDrain);
              res.once('close', onDrain);
              res.once('error', onErr);
              archive?.once('error', onErr);
            });
          }
        });
        appendChain = task.catch(() => {});
        return task;
      };

      try {
        // Process 1 page at a time by default on 512MB Render and stream every slice immediately into ZIP
        // so tall webtoons never accumulate all slice Buffers in memory simultaneously.
        await runWithConcurrency(pages, BUNDLE_PAGE_CONCURRENCY, async (p) => {
          if (clientAborted || earlyAbortBlocked) return;
          evictCacheIfUnderMemoryPressure();
          const idx = Number(p.index);
          if (!Number.isInteger(idx) || idx < 0 || !p.url) {
            failedPages.push({ index: p.index, url: p.url, error: 'Invalid page descriptor' });
            return;
          }
          const prefix = String(idx).padStart(digitCount, '0');
          try {
            const pageFetchSignal =
              typeof AbortSignal.any === 'function'
                ? AbortSignal.any([bundleAbortController.signal, AbortSignal.timeout(BUNDLE_PAGE_FETCH_DEADLINE_MS)])
                : bundleAbortController.signal;
            let { buffer: origBuf, magic } = await safeFetchImageBuffer(p.url, {
              referer: p.referer,
              userAgent: p.userAgent,
              signal: pageFetchSignal,
            });
            const origLen = origBuf.length;
            if (clientAborted) return;
            let sliceBytes = 0;
            let pageSliceCount = 0;
            const onSliceReady = async (s) => {
              if (clientAborted) return;
              ensureArchiveStarted();
              sliceBytes += s.buffer.length;
              pageSliceCount++;
              await appendWithBackpressure(s.buffer, { name: s.filename });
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
                  await appendWithBackpressure(Buffer.from(JSON.stringify(s.translation), 'utf8'), {
                    name: `_tr/${s.filename}.json`,
                  });
                } else {
                  trFailed++;
                  serverStats.translationsFailed++;
                }
              }
            };
            const bundleOpts = wantTranslate
              ? {
                  ...body,
                  tr: true,
                  runCpuSlot: withSharpSlot,
                  onSliceReady,
                  onSliceTranslate: (sliceRaw, sliceInfo) =>
                    translateRawImageWithLens(sliceRaw, sliceInfo, {
                      targetLang,
                      signal: bundleAbortController.signal,
                      runCpuSlot: withSharpSlot,
                    }),
                }
              : { ...body, runCpuSlot: withSharpSlot, onSliceReady };
            await compressAndSliceForBundle(origBuf, magic, prefix, bundleOpts);
            origBuf = null;
            if (clientAborted) return;
            if (pageSliceCount === 0) {
              failedPages.push({ index: idx, url: p.url, error: 'Empty compressed slice output' });
              return;
            }
            pageSlices[prefix] = pageSliceCount;
            origTotal += origLen;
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
            if (typeof res.destroy === 'function') res.destroy();
            else res.end();
          }
          return;
        } else {
          await appendWithBackpressure(
            Buffer.from(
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
              'utf8',
            ),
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
    } finally {
      inflightBundleCount = Math.max(0, inflightBundleCount - 1);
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

export {
  server,
  compressImageBuffer,
  compressAndSliceForBundle,
  acquireCompressSlot,
  releaseCompressSlot,
  debugReportStore,
  DebugReportStore,
  scrubSensitiveText,
};
