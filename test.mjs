import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import { PassThrough, Readable } from 'node:stream';
import sharp from 'sharp';
import {
  isPrivateOrReservedIp,
  detectImageMagic,
  compressImageBuffer,
  compressAndSliceForBundle,
  parseForwardedHeaders,
  createPinnedLookup,
  stripSensitiveCrossOriginHeaders,
  sanitizeKorotomiReleases,
  ByteLruCache,
  PerOriginPoliteLimiter,
  extractPaginatedNextUrls,
  handleRequest,
  validateUpstreamResponseCompleteness,
  computeBundleDigitCount,
  buildFetchCacheKey,
  mergeSameOriginRedirectCookies,
  acquireCompressSlot,
  releaseCompressSlot,
  MAX_INFLIGHT_COMPRESS,
  evaluateMemoryPressure,
  debugReportStore,
  DebugReportStore,
  scrubSensitiveText,
} from './server.js';
import {
  analyzePageContent,
  trimVerticalGutters,
  findSeamAwareCuts,
  mapQualityToAvif,
  AVIF_AUTO_MAX_PIXELS,
} from './pipeline.js';
import {
  encodeLensTranslateRequest,
  decodeLensTranslateResponse,
  extractLineText,
} from './lens-proto.js';
import {
  cleanBidiControls,
  isPredominantlyArabic,
  analyzeBorderRing,
  buildOverlayFromLensResponse,
  translateRawImageWithLens,
} from './lens-translator.js';
import {
  isBlockedHostname as cfIsBlockedHostname,
  parseSafeHttpUrl as cfParseSafeHttpUrl,
  fetchWithSafeRedirects as cfFetchWithSafeRedirects,
  detectRasterMagic as cfDetectRasterMagic,
  sniffAndCapImageStream as cfSniffAndCapImageStream,
  pingRenderHealth as cfPingRenderHealth,
} from './relay-cloudflare/src/index.js';
import {
  isBlockedHostname as vercelIsBlockedHostname,
  parseSafeHttpUrl as vercelParseSafeHttpUrl,
  fetchWithSafeRedirects as vercelFetchWithSafeRedirects,
  detectRasterMagic as vercelDetectRasterMagic,
  sniffAndCapImageStream as vercelSniffAndCapImageStream,
} from './relay-vercel/api/relay.js';

function makeNoisyColorBuffer(width, height) {
  const raw = Buffer.alloc(width * height * 3);
  let seed = 1337;
  for (let i = 0; i < raw.length; i += 3) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const v = (seed >>> 24) & 0xff;
    raw[i] = v;
    raw[i + 1] = (v + ((i / 3) % 128)) & 0xff;
    raw[i + 2] = (255 - v) & 0xff;
  }
  return raw;
}

describe('SSRF IP validation', () => {
  it('blocks private, loopback, IMDS, and IPv4-mapped IPv6 addresses', () => {
    for (const ip of [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.5.4',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '::1',
      'fc00::1',
      'fe80::1%eth0',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
    ]) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
    }
  });

  it('allows public IPv4 and IPv6 addresses', () => {
    for (const ip of ['1.1.1.1', '8.8.8.8', '104.16.132.229', '2606:4700:4700::1111']) {
      assert.equal(isPrivateOrReservedIp(ip), false, `Expected ${ip} to be allowed`);
    }
  });
});

describe('Magic-byte image detection', () => {
  it('rejects HTML/JSON/SVG payloads', () => {
    assert.equal(detectImageMagic(Buffer.from('<html><body>Cloudflare</body></html>')), null);
    assert.equal(detectImageMagic(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')), null);
    assert.equal(detectImageMagic(Buffer.from('{"error":"blocked"}')), null);
  });

  it('recognizes PNG and JPEG magic bytes', async () => {
    const png = await sharp({
      create: { width: 100, height: 100, channels: 3, background: { r: 10, g: 20, b: 30 } },
    })
      .png()
      .toBuffer();
    assert.equal(detectImageMagic(png), 'png');
  });
});

describe('V2 Content Analysis, Gutter Trimming & Seam-Aware Slicing', () => {
  it('detects B&W manga saved as 24-bit RGB vs full-color manhwa', async () => {
    // 24-bit RGB image with neutral gray + minor scanner tint
    const bwRaw = Buffer.alloc(200 * 200 * 3);
    for (let i = 0; i < bwRaw.length; i += 3) {
      const g = ((i / 3) % 2 === 0) ? 238 : 30;
      bwRaw[i] = g;
      bwRaw[i + 1] = g;
      bwRaw[i + 2] = Math.min(255, g + 2);
    }
    const bwPng = await sharp(bwRaw, { raw: { width: 200, height: 200, channels: 3 } }).png().toBuffer();
    const bwStats = await analyzePageContent(bwPng);
    assert.equal(bwStats.isGrayscale, true);
    assert.equal(bwStats.isHazyScan, true);

    const colorPng = await sharp(makeNoisyColorBuffer(200, 200), {
      raw: { width: 200, height: 200, channels: 3 },
    })
      .png()
      .toBuffer();
    const colorStats = await analyzePageContent(colorPng);
    assert.equal(colorStats.isGrayscale, false);
  });

  it('collapses long solid vertical voids while preserving drawn panels', () => {
    const width = 400;
    const height = 3000;
    const raw = Buffer.alloc(width * height * 3, 255); // solid white background
    // Panel 1: rows 100..600 (noisy art)
    const art1 = makeNoisyColorBuffer(width, 500);
    art1.copy(raw, 100 * width * 3);
    // Huge 1200px white void: rows 600..1800
    // Panel 2: rows 1800..2800 (noisy art)
    const art2 = makeNoisyColorBuffer(width, 1000);
    art2.copy(raw, 1800 * width * 3);

    const res = trimVerticalGutters(raw, { width, height, channels: 3 });
    assert.ok(res.trimmedPx >= 900, `Expected >= 900px trimmed, got ${res.trimmedPx}`);
    assert.equal(res.info.height, height - res.trimmedPx);
    assert.ok(res.savedHeightPct >= 30);
  });

  it('chooses clean white gutter instead of cutting through noisy panel art', () => {
    const width = 400;
    const height = 7000;
    // Fill entire image with high-variance noise
    const raw = makeNoisyColorBuffer(width, height);
    // Insert a clean 120px solid white gutter at y = 3300..3420 (near target 3500)
    raw.fill(255, 3300 * width * 3, 3420 * width * 3);

    const slices = findSeamAwareCuts(raw, { width, height, channels: 3 }, 3800);
    assert.equal(slices.length, 2);
    const cutY = slices[1].top;
    assert.ok(
      cutY >= 3300 && cutY <= 3420,
      `Expected seam-aware cut inside gutter [3300..3420], got ${cutY}`,
    );
  });

  it('maps WebP quality to calibrated AVIF quality cleanly', () => {
    assert.ok(mapQualityToAvif(82) >= 48 && mapQualityToAvif(82) <= 55);
    assert.ok(mapQualityToAvif(65) >= 38 && mapQualityToAvif(65) <= 45);
  });

  it('parses Base64 X-Target-Headers safely and strips hop-by-hop headers', () => {
    const rawHeaders = {
      Referer: 'https://mangalek.org/manga/test',
      Cookie: 'session_id=abc123',
      'X-Requested-With': 'XMLHttpRequest',
      Host: 'evil.internal',
      'X-Proxy-Key': 'leaked',
      'CF-Connecting-IP': '1.2.3.4',
    };
    const b64 = Buffer.from(JSON.stringify(rawHeaders), 'utf8').toString('base64');
    const clean = parseForwardedHeaders(b64);
    assert.equal(clean['Referer'], 'https://mangalek.org/manga/test');
    assert.equal(clean['Cookie'], 'session_id=abc123');
    assert.equal(clean['X-Requested-With'], 'XMLHttpRequest');
    assert.equal(clean['Host'], undefined);
    assert.equal(clean['X-Proxy-Key'], undefined);
    assert.equal(clean['CF-Connecting-IP'], undefined);
  });

  it('forwards POST Content-Type from outer request and deduplicates case-insensitive headers', () => {
    const rawHeaders = {
      'user-agent': 'CustomUA/1.0',
      'X-Requested-With': 'XMLHttpRequest',
    };
    const b64 = Buffer.from(JSON.stringify(rawHeaders), 'utf8').toString('base64');
    const clean = parseForwardedHeaders(
      b64,
      'https://lekmanga.net/manga/test/',
      'FallbackUA',
      'application/x-www-form-urlencoded; charset=utf-8',
    );
    assert.equal(clean['Content-Type'], 'application/x-www-form-urlencoded; charset=utf-8');
    const uaKeys = Object.keys(clean).filter((k) => k.toLowerCase() === 'user-agent');
    assert.equal(uaKeys.length, 1);
    assert.equal(clean[uaKeys[0]], 'CustomUA/1.0');
  });

  it('evicts oldest entries cleanly in ByteLruCache without exceeding byte cap', () => {
    const cache = new ByteLruCache(100);
    cache.set('a', 'valA', 20, 60_000);
    cache.set('b', 'valB', 20, 60_000);
    cache.set('c', 'valC', 20, 60_000);
    cache.set('d', 'valD', 20, 60_000);
    cache.set('e', 'valE', 20, 60_000);
    // Access 'a' so 'b' becomes oldest
    assert.equal(cache.get('a'), 'valA');
    cache.set('f', 'valF', 20, 60_000);
    assert.equal(cache.get('b'), null);
    assert.equal(cache.get('a'), 'valA');
    assert.equal(cache.get('f'), 'valF');
    assert.ok(cache.totalBytes <= 100);
  });

  it('enforces max concurrency per origin in PerOriginPoliteLimiter', async () => {
    const limiter = new PerOriginPoliteLimiter(2, 10);
    let active = 0;
    let maxSeen = 0;
    const tasks = Array.from({ length: 6 }, () =>
      limiter.run('olympustaff.com', async () => {
        active++;
        maxSeen = Math.max(maxSeen, active);
        await new Promise((r) => setTimeout(r, 30));
        active--;
      }),
    );
    await Promise.all(tasks);
    assert.ok(maxSeen <= 2, `Expected maxSeen <= 2, got ${maxSeen}`);
  });
});

describe('V2 Image Compression & Smart Codec Routing', () => {
  it('routes normal-height PNG (<=4000px) to AVIF in auto mode and WebP when fmt=webp', async () => {
    const png = await sharp(makeNoisyColorBuffer(1200, 1800), {
      raw: { width: 1200, height: 1800, channels: 3 },
    })
      .png()
      .toBuffer();

    const avifOut = await compressImageBuffer(png, 'png', { w: '800', q: '65', jpg: '0', bw: '0' });
    assert.equal(avifOut.ext, 'avif');
    assert.equal(avifOut.bypassed, false);
    assert.ok(avifOut.buffer.length < png.length);

    const webpOut = await compressImageBuffer(png, 'png', { w: '800', q: '65', fmt: 'webp' });
    assert.equal(webpOut.ext, 'webp');
    assert.equal(webpOut.bypassed, false);
    assert.ok(webpOut.buffer.length < png.length);

    const meta = await sharp(avifOut.buffer).metadata();
    assert.equal(meta.width, 800);
  });

  it('routes tall un-sliced strip (4001..16383px) to WebP for lag-free Korotomi scrolling', async () => {
    const raw = makeNoisyColorBuffer(600, 6000);
    const png = await sharp(raw, { raw: { width: 600, height: 6000, channels: 3 } }).png().toBuffer();

    const out = await compressImageBuffer(png, 'png', { w: '600', q: '65', jpg: '0', trim: '0' });
    assert.equal(out.ext, 'webp');
    assert.equal(out.bypassed, false);
  });

  it('automatically switches to MozJPEG/Jpegli when resized height exceeds WebP 16383px limit', async () => {
    const tallPng = await sharp({
      create: { width: 800, height: 17000, channels: 3, background: { r: 220, g: 220, b: 220 } },
    })
      .png()
      .toBuffer();

    const out = await compressImageBuffer(tallPng, 'png', { w: '800', q: '65', jpg: '0', trim: '0' });
    assert.equal(out.ext, 'jpg');
    assert.match(out.tierLabel, /(jpeg-tall-fallback|jpegli-tall)/);
  });

  it('slices ultra-tall strips into <=3800px lag-free AVIF segments for chapter bundle', async () => {
    const raw = makeNoisyColorBuffer(800, 10000);
    const tallPng = await sharp(raw, { raw: { width: 800, height: 10000, channels: 3 } }).png().toBuffer();

    const slices = await compressAndSliceForBundle(tallPng, 'png', '000', {
      w: '800',
      q: '65',
      maxSliceHeight: '3800',
      trim: '0',
    });
    assert.ok(slices.length >= 3, `Expected >= 3 slices, got ${slices.length}`);
    assert.equal(slices[0].filename, '000__001.avif');
    assert.equal(slices[1].filename, '000__002.avif');
  });
});

describe('Tier 0 Hardening: Node 20+ Pinned Lookup, Cross-Origin Redirects, Streaming Bundle', () => {
  it('createPinnedLookup satisfies both Node 20+ autoSelectFamily (opts.all=true) and legacy lookup', async () => {
    const lookup = createPinnedLookup({ address: '127.0.0.1', family: 4 });

    const allRes = await new Promise((resolve, reject) => {
      lookup('example.test', { all: true }, (err, list) => (err ? reject(err) : resolve(list)));
    });
    assert.deepEqual(allRes, [{ address: '127.0.0.1', family: 4 }]);

    const singleRes = await new Promise((resolve, reject) => {
      lookup('example.test', { family: 0 }, (err, addr, fam) => (err ? reject(err) : resolve({ addr, fam })));
    });
    assert.deepEqual(singleRes, { addr: '127.0.0.1', fam: 4 });

    // Real Node 20+ socket test with http.request using createPinnedLookup
    const localServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok-pinned');
    });
    await new Promise((resolve) => localServer.listen(0, '127.0.0.1', resolve));
    const { port } = localServer.address();
    try {
      const body = await new Promise((resolve, reject) => {
        const req = http.request(
          {
            hostname: 'pinned.invalid',
            port,
            path: '/',
            method: 'GET',
            lookup: createPinnedLookup({ address: '127.0.0.1', family: 4 }),
          },
          (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(body, 'ok-pinned');
    } finally {
      await new Promise((resolve) => localServer.close(resolve));
    }
  });

  it('stripSensitiveCrossOriginHeaders removes Cookie, Authorization, Proxy-Authorization, Referer, Origin', () => {
    const stripped = stripSensitiveCrossOriginHeaders({
      Cookie: 'sid=secret',
      Authorization: 'Bearer tok',
      'Proxy-Authorization': 'Basic abc',
      Referer: 'https://source-a.example/ch1',
      Origin: 'https://source-a.example',
      'User-Agent': 'Korotomi/1.0',
      Accept: '*/*',
    });
    assert.equal(stripped.Cookie, undefined);
    assert.equal(stripped.Authorization, undefined);
    assert.equal(stripped['Proxy-Authorization'], undefined);
    assert.equal(stripped.Referer, undefined);
    assert.equal(stripped.Origin, undefined);
    assert.equal(stripped['User-Agent'], 'Korotomi/1.0');
    assert.equal(stripped.Accept, '*/*');
  });

  it('extracts same-origin next page URLs from paginated chapter HTML and ignores cross-origin or non-page-1', () => {
    const html = `
      <nav>
        <a href="https://olympustaff.com/series/solo?page=2">2</a>
        <a href="?page=3">3</a>
        <a href="?page=4">4</a>
        <a href="?page=5">5</a>
        <a href="https://evil.example.com/series/solo?page=2">Evil</a>
      </nav>
    `;
    const urls = extractPaginatedNextUrls('https://olympustaff.com/series/solo', html, 3);
    assert.deepEqual(urls, [
      'https://olympustaff.com/series/solo?page=2',
      'https://olympustaff.com/series/solo?page=3',
      'https://olympustaff.com/series/solo?page=4',
    ]);

    // Already on page 2 -> do not prefetch again
    assert.deepEqual(
      extractPaginatedNextUrls('https://olympustaff.com/series/solo?page=2', html, 3),
      [],
    );
  });

  it('extracts next page URLs from JSON last_page responses', () => {
    const json = JSON.stringify({ data: [], current_page: 1, last_page: 4 });
    const urls = extractPaginatedNextUrls('https://api.example.org/chapters?page=1', json, 3);
    assert.deepEqual(urls, [
      'https://api.example.org/chapters?page=2',
      'https://api.example.org/chapters?page=3',
      'https://api.example.org/chapters?page=4',
    ]);
  });

  it('streams /chapter-bundle ZIP with _bundle_meta.json, enforces limits & SSRF blocking, and removes /fetch-batch', async () => {
    const invoke = async (urlPath, payload) => {
      const req = Readable.from([Buffer.from(JSON.stringify(payload), 'utf8')]);
      req.method = 'POST';
      req.url = urlPath;
      req.headers = { 'content-type': 'application/json' };
      let statusCode = 0;
      let headers = {};
      const res = new PassThrough();
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.writeHead = (code, hdrs) => {
        statusCode = code;
        headers = hdrs || {};
      };
      await handleRequest(req, res);
      return { statusCode, headers, raw: Buffer.concat(chunks) };
    };

    // Dead /fetch-batch endpoint should return 404
    const deadBatch = await invoke('/fetch-batch', { items: [{ url: 'https://example.com' }] });
    assert.equal(deadBatch.statusCode, 404);

    // Empty pages array should return 400
    const emptyBundle = await invoke('/chapter-bundle', { pages: [] });
    assert.equal(emptyBundle.statusCode, 400);

    // When ALL pages fail (e.g. SSRF blocked or origin blocking Render), must return HTTP 502 JSON (never HTTP 200)
    const ssrfBundle = await invoke('/chapter-bundle', {
      pages: [
        { index: 0, url: 'http://127.0.0.1/secret.png' },
        { index: 1, url: 'http://169.254.169.254/latest/meta-data/' },
      ],
    });
    assert.equal(ssrfBundle.statusCode, 502);
    const ssrfJson = JSON.parse(ssrfBundle.raw.toString('utf8'));
    assert.equal(ssrfJson.succeededPages, 0);
    assert.equal(ssrfJson.failedPages.length, 2);
  });

  it('validates upstream response completeness (res.complete & Content-Length) and bundle digitCount', () => {
    // Premature termination (res.complete === false) must be rejected
    assert.ok(validateUpstreamResponseCompleteness(false, '1024', 1024, 'GET'));
    // Truncated body vs Content-Length must be rejected on GET
    assert.ok(validateUpstreamResponseCompleteness(true, '2048', 1024, 'GET'));
    // Exact match passes
    assert.equal(validateUpstreamResponseCompleteness(true, '2048', 2048, 'GET'), null);
    // Chunked response without Content-Length passes when res.complete === true
    assert.equal(validateUpstreamResponseCompleteness(true, undefined, 512, 'GET'), null);
    // HEAD request with Content-Length > 0 and 0 body bytes passes
    assert.equal(validateUpstreamResponseCompleteness(true, '2048', 0, 'HEAD'), null);

    // digitCount respects totalPages hint even when only a subset of missing pages is sent
    assert.equal(computeBundleDigitCount([{ index: 1 }, { index: 2 }], 0), 3);
    assert.equal(computeBundleDigitCount([{ index: 5 }, { index: 12 }], 1250), 4);
    assert.equal(computeBundleDigitCount([{ index: 999 }, { index: 1005 }], 0), 4);
  });

  it('protects /korotomi-update/* with dedicated app key and rewrites private assets without leaking repo URL', async () => {
    const req = Readable.from([]);
    req.method = 'GET';
    req.url = '/korotomi-update/releases';
    req.headers = {};
    let statusCode = 0;
    const chunks = [];
    const res = {
      writeHead(code) {
        statusCode = code;
      },
      end(buf) {
        if (buf) chunks.push(Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf)));
      },
    };
    await handleRequest(req, res);
    assert.equal(statusCode, 401);

    const sanitized = sanitizeKorotomiReleases(
      [
        {
          tag_name: 'v1.14.2',
          body: 'Tier 1 fixes',
          html_url: 'https://github.com/Koros1Sama/korotomi/releases/tag/v1.14.2',
          prerelease: false,
          draft: false,
          assets: [
            { id: 12345, name: 'Korotomi-arm64-v8a-v1.14.2.apk', browser_download_url: 'https://private.example/a' },
            { id: 99999, name: 'checksums.txt', browser_download_url: 'https://private.example/b' },
          ],
        },
        { tag_name: 'v1.14.3-draft', draft: true, assets: [{ id: 1, name: 'x.apk' }] },
      ],
      'https://komikku-smart-proxy.onrender.com',
      'secret_key',
    );
    assert.equal(sanitized.length, 1);
    assert.equal(sanitized[0].html_url, 'https://github.com/Koros1Sama/korotomi-releases/releases/tag/v1.14.2');
    assert.equal(sanitized[0].assets.length, 1);
    assert.equal(
      sanitized[0].assets[0].browser_download_url,
      'https://komikku-smart-proxy.onrender.com/korotomi-update/asset/12345?k=secret_key',
    );
  });
});

// Helper to build synthetic LensOverlayServerResponse protobuf bytes for deterministic unit tests
function pbVarint(v) {
  let n = BigInt(v);
  const out = [];
  while (n > 0x7fn) {
    out.push(Number((n & 0x7fn) | 0x80n));
    n >>= 7n;
  }
  out.push(Number(n));
  return Buffer.from(out);
}
function pbFloat(fn, val) {
  const b = Buffer.alloc(4);
  b.writeFloatLE(val, 0);
  return Buffer.concat([pbVarint((fn << 3) | 5), b]);
}
function pbLen(fn, buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf, 'utf8');
  return Buffer.concat([pbVarint((fn << 3) | 2), pbVarint(b.length), b]);
}
function pbVar(fn, val) {
  return Buffer.concat([pbVarint((fn << 3) | 0), pbVarint(val)]);
}

describe('Google Lens Protobuf & Arabic Overlay Engine', () => {
  it('encodes valid LensOverlayServerRequest and decodes LensOverlayServerResponse with patches', () => {
    const fakeJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);
    const reqBuf = encodeLensTranslateRequest({
      imageBytes: fakeJpeg,
      width: 800,
      height: 1200,
      targetLanguage: 'ar',
    });
    assert.ok(reqBuf.length > 40);
    assert.ok(reqBuf.includes(Buffer.from('ar', 'utf8')));
    assert.ok(reqBuf.includes(fakeJpeg));

    const boxBuf = Buffer.concat([
      pbFloat(1, 0.5),
      pbFloat(2, 0.25),
      pbFloat(3, 0.4),
      pbFloat(4, 0.08),
      pbFloat(5, 0.0),
      pbVar(6, 1),
    ]);
    const geomBuf = pbLen(1, boxBuf);
    const wordBuf = Buffer.concat([pbLen(2, 'Hello'), pbLen(3, ' ')]);
    const wordBuf2 = pbLen(2, 'World');
    const srcLine = Buffer.concat([pbLen(1, wordBuf), pbLen(1, wordBuf2), pbLen(2, geomBuf)]);
    const paraBuf = Buffer.concat([pbLen(2, srcLine), pbLen(3, geomBuf), pbVar(4, 0), pbLen(5, 'en')]);
    const textBuf = Buffer.concat([pbLen(1, pbLen(1, paraBuf)), pbLen(2, 'en')]);

    const translatedStr = 'مرحبا\u200F بالعالم';
    const trStyle = Buffer.concat([pbVar(1, 0xff111111), pbVar(2, 0xffffffff)]);
    const trWord1 = Buffer.concat([pbVar(1, 0), pbVar(2, 6)]);
    const trWord2 = Buffer.concat([pbVar(1, 7), pbVar(2, translatedStr.length)]);
    const fakeWebp = Buffer.from('RIFF\x10\x00\x00\x00WEBPVP8 ');
    const bgData = Buffer.concat([
      pbLen(1, fakeWebp),
      pbVar(2, 64),
      pbVar(3, 16),
      pbFloat(4, 0.2),
      pbFloat(5, 0.15),
      pbVar(6, 3),
    ]);
    const trLine = Buffer.concat([
      pbVar(1, 0),
      pbVar(2, translatedStr.length),
      pbLen(3, trStyle),
      pbLen(5, trWord1),
      pbLen(5, trWord2),
      pbLen(9, bgData),
    ]);
    const trData = Buffer.concat([
      pbLen(1, pbVar(1, 1)), // SUCCESS
      pbLen(2, 'ar'),
      pbLen(3, 'en'),
      pbLen(4, translatedStr),
      pbLen(5, trLine),
      pbVar(7, 1), // RTL
      pbVar(8, 2), // CENTER
    ]);
    const objectsResp = Buffer.concat([pbLen(3, textBuf), pbLen(4, pbLen(10, trData))]);
    const serverResp = pbLen(2, objectsResp);

    const decoded = decodeLensTranslateResponse(serverResp);
    assert.equal(decoded.errorType, 0);
    assert.equal(decoded.text.contentLanguage, 'en');
    assert.equal(decoded.text.paragraphs.length, 1);
    assert.equal(decoded.deepGleams.length, 1);
    assert.equal(decoded.deepGleams[0].translation, translatedStr);
    assert.equal(extractLineText(translatedStr, decoded.deepGleams[0].lines[0], null), translatedStr);

    // 1) Flat white speech bubble -> should classify as solid and strip WebP patch + strip BiDi \u200F
    const whiteRaw = Buffer.alloc(200 * 200 * 3, 255);
    const flatOverlay = buildOverlayFromLensResponse(decoded, whiteRaw, { width: 200, height: 200, channels: 3 }, 'ar');
    assert.equal(flatOverlay.status, 'ok');
    assert.equal(flatOverlay.blocks.length, 1);
    assert.equal(flatOverlay.blocks[0].lines[0].text, 'مرحبا بالعالم');
    assert.equal(flatOverlay.blocks[0].lines[0].bgMode, 'solid');
    assert.equal(flatOverlay.blocks[0].lines[0].patchB64, null);

    // 2) Noisy colored art -> should classify as patch and preserve WebP patch
    const noisyRaw = makeNoisyColorBuffer(200, 200);
    const patchOverlay = buildOverlayFromLensResponse(decoded, noisyRaw, { width: 200, height: 200, channels: 3 }, 'ar');
    assert.equal(patchOverlay.blocks[0].lines[0].bgMode, 'patch');
    assert.equal(patchOverlay.blocks[0].lines[0].patchB64, fakeWebp.toString('base64'));
  });

  it('detects predominantly Arabic text and strips invisible BiDi controls', () => {
    assert.equal(isPredominantlyArabic('مرحباً بك في الفصل الأول من المانجا'), true);
    assert.equal(isPredominantlyArabic('Hello world chapter 12!'), false);
    assert.equal(isPredominantlyArabic('こんにちは世界'), false);
    assert.equal(cleanBidiControls('\u200Fنص\u200B  عربي\u202E'), 'نص عربي');
  });

  it('analyzes 3px border rings accurately and wires /tr/:id & /health', async () => {
    const whiteRaw = Buffer.alloc(100 * 100 * 3, 250);
    const flatRing = analyzeBorderRing(whiteRaw, { width: 100, height: 100, channels: 3 }, {
      centerX: 0.5,
      centerY: 0.5,
      width: 0.4,
      height: 0.2,
    });
    assert.equal(flatRing.isFlat, true);
    assert.equal(flatRing.hex, '#FAFAFA');

    const noisyRing = analyzeBorderRing(makeNoisyColorBuffer(100, 100), { width: 100, height: 100, channels: 3 }, {
      centerX: 0.5,
      centerY: 0.5,
      width: 0.4,
      height: 0.2,
    });
    assert.equal(noisyRing.isFlat, false);

    // Verify /tr/:id rejects invalid id with 400 and missing id with 404
    const callRoute = async (url) => {
      const req = Readable.from([]);
      req.method = 'GET';
      req.url = url;
      req.headers = {};
      let status = 0;
      const chunks = [];
      await handleRequest(req, {
        writeHead(c) { status = c; },
        end(b) { if (b) chunks.push(Buffer.isBuffer(b) ? b : Buffer.from(String(b))); },
      });
      return { status, body: Buffer.concat(chunks).toString('utf8') };
    };
    assert.equal((await callRoute('/tr/not-hex!')).status, 400);
    assert.equal((await callRoute('/tr/0123456789abcdef01234567')).status, 404);
    const health = await callRoute('/health');
    assert.equal(health.status, 200);
    assert.ok(JSON.parse(health.body).features.includes('lens-translate-ar'));
  });

  it('caps slice height <= 3200 when tr=1 in compressAndSliceForBundle and survives Lens error gracefully', async () => {
    const raw = makeNoisyColorBuffer(300, 4200);
    const png = await sharp(raw, { raw: { width: 300, height: 4200, channels: 3 } }).png().toBuffer();
    let called = 0;
    const slices = await compressAndSliceForBundle(png, 'png', '001', {
      w: 300,
      q: 60,
      fmt: 'webp',
      trim: false,
      tr: true,
      maxSliceHeight: 3800,
      onSliceTranslate: async (_sliceRaw, sliceInfo) => {
        called++;
        assert.ok(sliceInfo.height <= 3200, `Expected slice <= 3200px, got ${sliceInfo.height}`);
        return { v: 1, target: 'ar', status: 'ok', srcLang: 'en', w: sliceInfo.width, h: sliceInfo.height, blocks: [] };
      },
    });
    assert.equal(slices.length, 2);
    assert.equal(called, 2);
    assert.equal(slices[0].translation.status, 'ok');

    // Non-fatal degradation when Lens endpoint fails
    const errOverlay = await translateRawImageWithLens(
      Buffer.alloc(64 * 64 * 3, 255),
      { width: 64, height: 64, channels: 3 },
      { endpoint: 'http://127.0.0.1:1/unreachable', maxRetries: 0, timeoutMs: 300 },
    );
    assert.equal(errOverlay.status, 'error');
  });

  it('erases ALL source lines even when Lens merges fewer translated lines (prevents un-erased English)', () => {
    const whiteRaw = Buffer.alloc(200 * 200 * 3, 255);
    const decoded = {
      errorType: 0,
      text: {
        contentLanguage: 'en',
        paragraphs: [
          {
            writingDirection: 0,
            box: { centerX: 0.5, centerY: 0.5, width: 0.6, height: 0.3, rotationZ: 0 },
            lines: [
              { text: 'LINE ONE', box: { centerX: 0.5, centerY: 0.4, width: 0.5, height: 0.08, rotationZ: 0 } },
              { text: 'LINE TWO', box: { centerX: 0.5, centerY: 0.5, width: 0.5, height: 0.08, rotationZ: 0 } },
              { text: 'LINE THREE', box: { centerX: 0.5, centerY: 0.6, width: 0.5, height: 0.08, rotationZ: 0 } },
            ],
          },
        ],
      },
      deepGleams: [
        {
          statusCode: 1,
          sourceLanguage: 'en',
          translation: 'ترجمة مختصرة',
          writingDirection: 1,
          alignment: 2,
          lines: [
            { start: 0, end: 12, textColor: 0xff000000, backgroundColor: 0xffffffff, words: [], backgroundImage: null },
          ],
        },
      ],
    };
    const overlay = buildOverlayFromLensResponse(decoded, whiteRaw, { width: 200, height: 200, channels: 3 }, 'ar');
    assert.equal(overlay.status, 'ok');
    assert.equal(overlay.blocks.length, 1);
    assert.equal(overlay.blocks[0].reflow, true);
    assert.equal(overlay.blocks[0].lines.length, 3, 'All 3 source lines must be kept for Pass-1 erasure');
    assert.equal(overlay.blocks[0].lines[2].text, '');
    assert.ok(overlay.blocks[0].hull.length >= 4, 'Convex hull must enclose all 3 source lines');
  });
});

describe('2-Hop Relays SSRF & server.js resilience (v1.17.0 audit fixes)', () => {
  it('blocks IPv4-mapped IPv6, link-local, multicast, and redirect SSRF on BOTH Cloudflare & Vercel relays', async () => {
    for (const [name, isBlocked, parseSafe, safeFetch] of [
      ['cloudflare', cfIsBlockedHostname, cfParseSafeHttpUrl, cfFetchWithSafeRedirects],
      ['vercel', vercelIsBlockedHostname, vercelParseSafeHttpUrl, vercelFetchWithSafeRedirects],
    ]) {
      assert.equal(isBlocked('::ffff:127.0.0.1'), true, `${name} must block dotted IPv4-mapped loopback`);
      assert.equal(isBlocked('::ffff:7f00:1'), true, `${name} must block hex IPv4-mapped loopback`);
      assert.equal(isBlocked('fe80::1'), true, `${name} must block IPv6 link-local`);
      assert.equal(isBlocked('ff02::1'), true, `${name} must block IPv6 multicast`);
      assert.equal(parseSafe('http://[::ffff:127.0.0.1]/secret'), null, `${name} URL parser must block v4-mapped IPv6`);
      assert.equal(parseSafe('http://169.254.169.254/latest/meta-data/'), null, `${name} must block AWS metadata IP`);
      assert.ok(parseSafe('https://cdn.example.com/ch1/001.jpg'), `${name} must allow public CDN`);

      // Redirect SSRF test: public URL 302 -> http://127.0.0.1/admin MUST be blocked with 403!
      const mockFetch = async () =>
        new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/admin' } });
      const res = await safeFetch(
        new URL('https://cdn.example.com/start.jpg'),
        'GET',
        new Headers(),
        new AbortController().signal,
        mockFetch,
      );
      assert.ok(res.errorResponse, `${name} must reject 302 redirect to loopback`);
      assert.equal(res.errorResponse.status, 403);
    }
  });

  it('returns HTTP 400 cleanly on malformed request URLs instead of crashing Node', async () => {
    const req = Readable.from([]);
    req.method = 'GET';
    req.url = 'http://[::1'; // malformed URL
    req.headers = {};
    let status = 0;
    await handleRequest(req, {
      writeHead(c) { status = c; },
      end() {},
    });
    assert.equal(status, 400);
  });
});

describe('Phase 1A Audit Hardening (Dockerfile, IPv6 SSRF, /fetch cache/cookies, Alpha & AbortSignal)', () => {
  it('Dockerfile copies lens-translator.js and lens-proto.js so Docker boots cleanly', () => {
    const dockerfile = fs.readFileSync(new URL('./Dockerfile', import.meta.url), 'utf8');
    assert.ok(dockerfile.includes('lens-translator.js'), 'Dockerfile must COPY lens-translator.js');
    assert.ok(dockerfile.includes('lens-proto.js'), 'Dockerfile must COPY lens-proto.js');
  });

  it('blocks non-canonical IPv6 loopback, bracketed IPv6, and expanded IPv4-mapped SSRF', () => {
    assert.equal(isPrivateOrReservedIp('0:0:0:0:0:0:0:1'), true);
    assert.equal(isPrivateOrReservedIp('0000::1'), true);
    assert.equal(isPrivateOrReservedIp('[::1]'), true);
    assert.equal(isPrivateOrReservedIp('0:0:0:0:0:ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('0:0:0:0:0:ffff:7f00:0001'), true);
    assert.equal(isPrivateOrReservedIp('::127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('2606:4700:4700::1111'), false);
  });

  it('builds header-aware /fetch cache keys, merges same-origin redirect cookies cleanly, and exempts 304/204', () => {
    const htmlKey = buildFetchCacheKey('https://example.com/a', { Accept: 'text/html' });
    const jsonKey = buildFetchCacheKey('https://example.com/a', { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' });
    assert.ok(htmlKey && jsonKey && htmlKey !== jsonKey);
    assert.equal(buildFetchCacheKey('https://example.com/a', { Cookie: 'sid=1' }), null);
    assert.equal(buildFetchCacheKey('https://example.com/a', { 'X-CSRF-Token': 'abc' }), null);

    const merged = mergeSameOriginRedirectCookies(
      { cookie: 'sid=old; keep=1', Accept: 'text/html' },
      ['sid=new; Path=/; HttpOnly', 'keep=x; Max-Age=0'],
    );
    assert.equal(merged.cookie, undefined);
    assert.equal(merged.Cookie, 'sid=new');

    assert.equal(validateUpstreamResponseCompleteness(true, '1234', 0, 'GET', 304), null);
    assert.equal(validateUpstreamResponseCompleteness(true, '1234', 0, 'GET', 204), null);
  });

  it('flattens transparent RGBA manga PNG onto white (not black) and respects AbortSignal in Lens', async () => {
    // 200x200 RGBA PNG: top half fully transparent (r=g=b=0, a=0), bottom half noisy opaque art so JPEG compresses smaller than PNG
    const rgba = Buffer.alloc(200 * 200 * 4, 0);
    let seed = 1337;
    for (let y = 100; y < 200; y++) {
      for (let x = 0; x < 200; x++) {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        const off = (y * 200 + x) * 4;
        rgba[off] = (seed >>> 16) & 0xff;
        rgba[off + 1] = (seed >>> 8) & 0xff;
        rgba[off + 2] = seed & 0xff;
        rgba[off + 3] = 255;
      }
    }
    const png = await sharp(rgba, { raw: { width: 200, height: 200, channels: 4 } }).png().toBuffer();
    const analysis = await analyzePageContent(png);
    assert.ok(analysis.p98 >= 245, `Transparent PNG must flatten to white, got p98=${analysis.p98}`);
    const comp = await compressImageBuffer(png, 'png', { w: 200, q: 70, fmt: 'jpg', trim: false });
    assert.equal(comp.bypassed, false, 'Noisy RGBA PNG must compress smaller as JPEG');
    const decoded = await sharp(comp.buffer).raw().toBuffer();
    assert.ok(decoded[0] >= 240, `Top transparent row must flatten to white (>=240), got ${decoded[0]}`);

    const ac = new AbortController();
    ac.abort();
    const aborted = await translateRawImageWithLens(
      Buffer.alloc(32 * 32 * 3, 255),
      { width: 32, height: 32, channels: 3 },
      { signal: ac.signal },
    );
    assert.equal(aborted.status, 'error');
  });
});

describe('Wave 1A Hardening (Shared Relay Core, Magic-Byte Sniff, Byte Cap, Cross-Origin Headers & Lens Non-Retryable)', () => {
  it('enforces port 80/443 only and blocks IPv4-compatible & discard IPv6 on BOTH relays', () => {
    for (const parseFn of [cfParseSafeHttpUrl, vercelParseSafeHttpUrl]) {
      assert.ok(parseFn('https://cdn.example.com/1.jpg'));
      assert.ok(parseFn('http://cdn.example.com:80/1.jpg'));
      assert.ok(parseFn('https://cdn.example.com:443/1.jpg'));
      assert.equal(parseFn('http://cdn.example.com:8080/1.jpg'), null);
      assert.equal(parseFn('https://cdn.example.com:6379/1.jpg'), null);
      assert.equal(parseFn('https://user:pass@cdn.example.com/1.jpg'), null);
    }
    for (const blockFn of [cfIsBlockedHostname, vercelIsBlockedHostname]) {
      assert.equal(blockFn('::127.0.0.1'), true);
      assert.equal(blockFn('::7f00:1'), true);
      assert.equal(blockFn('100::1'), true);
      assert.equal(blockFn('cdn.example.com'), false);
    }
  });

  it('sniffs raster magic bytes across small chunks, rejects HTML/EXE without locked-stream throw, enforces byte cap, and skips HEAD', async () => {
    // 1) Small 2-byte chunks of a valid PNG pass magic-byte sniffing
    const pngBytes = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 73, 72, 68, 82, 1, 2, 3, 4]);
    const chunkedPng = new ReadableStream({
      start(c) {
        for (let i = 0; i < pngBytes.length; i += 2) {
          c.enqueue(pngBytes.subarray(i, i + 2));
        }
        c.close();
      },
    });
    const ok = await cfSniffAndCapImageStream({ body: chunkedPng }, 'GET', 1024);
    assert.equal(ok.ok, true);
    assert.equal(ok.detectedMime, 'image/png');
    const out = Buffer.from(await new Response(ok.stream).arrayBuffer());
    assert.deepEqual(out, Buffer.from(pngBytes));

    // 2) HTML masquerading as application/octet-stream is rejected cleanly (no locked-stream TypeError!)
    let cancelled = false;
    const htmlStream = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode('<html><body>Not an image</body></html>'));
      },
      cancel() {
        cancelled = true;
      },
    });
    const bad = await vercelSniffAndCapImageStream({ body: htmlStream }, 'GET', 1024);
    assert.equal(bad.ok, false);
    assert.equal(bad.status, 415);
    assert.equal(cancelled, true);

    // 3) Chunked stream exceeding hard cap aborts stream cleanly
    const jpegHead = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 74, 70, 73, 70, 0, 1, 1, 0, 0, 1]);
    const bigStream = new ReadableStream({
      start(c) {
        c.enqueue(jpegHead);
        c.enqueue(new Uint8Array(64));
        c.close();
      },
    });
    const capped = await cfSniffAndCapImageStream({ body: bigStream }, 'GET', 32);
    assert.equal(capped.ok, true);
    await assert.rejects(() => new Response(capped.stream).arrayBuffer());

    // 4) HEAD skips body sniffing
    const headRes = await vercelSniffAndCapImageStream({ body: null }, 'HEAD', 1024);
    assert.equal(headRes.ok, true);
    assert.equal(headRes.stream, null);
    assert.equal(cfDetectRasterMagic(jpegHead), 'image/jpeg');
    assert.equal(vercelDetectRasterMagic(new Uint8Array([0x50, 0x4b, 0x03, 0x04])), null);
  });

  it('strips x-api-key, x-auth-token, x-csrf-token, x-xsrf-token on cross-origin redirects', () => {
    const cleaned = stripSensitiveCrossOriginHeaders({
      Cookie: 'a=1',
      Authorization: 'Bearer x',
      'X-Api-Key': 'k1',
      'X-Auth-Token': 'k2',
      'X-CSRF-Token': 'k3',
      'X-XSRF-Token': 'k4',
      Accept: 'text/html',
    });
    assert.deepEqual(cleaned, { Accept: 'text/html' });
  });

  it('does NOT retry non-retryable HTTP 400 from Google Lens', async () => {
    let calls = 0;
    const srv = http.createServer((_req, res) => {
      calls++;
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Request');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const port = srv.address().port;
    try {
      const tr = await translateRawImageWithLens(
        Buffer.alloc(32 * 32 * 3, 255),
        { width: 32, height: 32, channels: 3 },
        { endpoint: `http://127.0.0.1:${port}/v1/crupload`, maxRetries: 2 },
      );
      assert.equal(tr.status, 'error');
      assert.equal(calls, 1, `Expected 1 attempt on HTTP 400 (no retry), got ${calls}`);
    } finally {
      srv.close();
    }
  });

  it('pings Render /health safely from Cloudflare Cron trigger (07:00-02:00 Yemen / 04-22 UTC)', async () => {
    const wranglerToml = fs.readFileSync(new URL('./relay-cloudflare/wrangler.toml', import.meta.url), 'utf8');
    assert.ok(wranglerToml.includes('*/12 4-22 * * *'), 'wrangler.toml must schedule 07:00-02:00 Yemen (04-22 UTC)');

    let requestedUrl = '';
    const okRes = await cfPingRenderHealth({}, async (url) => {
      requestedUrl = url;
      return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.status, 200);
    assert.equal(requestedUrl, 'https://komikku-smart-proxy.onrender.com/health');

    // SSRF guard: must refuse non-https or private IP overrides
    const badRes = await cfPingRenderHealth({ RENDER_PROXY_URL: 'http://127.0.0.1:7860' }, async () => {
      throw new Error('must not fetch loopback');
    });
    assert.equal(badRes.ok, false);
  });

  it('queues >MAX_INFLIGHT_COMPRESS concurrent /compress slots in FIFO order and drops disconnected clients via res close', async () => {
    const makeRes = () => {
      const ee = new EventEmitter();
      ee.destroyed = false;
      ee.writableEnded = false;
      return ee;
    };
    // Fill all active compress slots
    const active = Array.from({ length: MAX_INFLIGHT_COMPRESS }, () => makeRes());
    for (const r of active) {
      assert.equal(await acquireCompressSlot(r), true);
    }
    try {
      const queuedA = makeRes();
      const queuedAborted = makeRes();
      const queuedB = makeRes();
      const pA = acquireCompressSlot(queuedA);
      const pAborted = acquireCompressSlot(queuedAborted);
      const pB = acquireCompressSlot(queuedB);

      // Client aborts while queued -> resolves null immediately without leaking a slot
      queuedAborted.emit('close');
      assert.equal(await pAborted, null);

      // Release 2 active slots -> queuedA then queuedB are granted cleanly (no instant 503)
      releaseCompressSlot();
      assert.equal(await pA, true);
      releaseCompressSlot();
      assert.equal(await pB, true);
    } finally {
      for (let i = 0; i < MAX_INFLIGHT_COMPRESS; i++) releaseCompressSlot();
    }
  });

  it('includes X-Proxy-Bridge and X-Upstream-Error headers on /fetch error replies', async () => {
    const req = new Readable({ read() { this.push(null); } });
    req.method = 'GET';
    req.url = '/fetch?url=http%3A%2F%2F127.0.0.1%2Fblocked';
    req.headers = { host: 'localhost' };

    let statusCode = 0;
    let headersOut = {};
    const res = {
      writeHead(code, hdrs) {
        statusCode = code;
        headersOut = hdrs || {};
      },
      end() {},
    };
    await handleRequest(req, res);
    assert.equal(statusCode, 403);
    assert.equal(headersOut['X-Proxy-Bridge'], 'komikku-v2');
    assert.equal(headersOut['X-Upstream-Error'], '1');
  });

  it('createPinnedLookup preserves multi-address Happy Eyeballs list and relays request Accept-Encoding: identity', async () => {
    const lookup = createPinnedLookup({
      address: '1.1.1.1',
      family: 4,
      addresses: [
        { address: '1.1.1.1', family: 4 },
        { address: '2606:4700:4700::1111', family: 6 },
      ],
    });
    const allList = await new Promise((resolve, reject) => {
      lookup('dual.example', { all: true }, (err, list) => (err ? reject(err) : resolve(list)));
    });
    assert.deepEqual(allList, [
      { address: '1.1.1.1', family: 4 },
      { address: '2606:4700:4700::1111', family: 6 },
    ]);
    const coreSrc = fs.readFileSync(new URL('./relay-shared/core.js', import.meta.url), 'utf8');
    assert.ok(coreSrc.includes("'Accept-Encoding': 'identity'"), 'relay-shared must send Accept-Encoding: identity');
  });

  it('512MB Render OOM hardening: jemalloc Dockerfile, sharp cache=0/conc=1, memory pressure guard, and streaming slices', async () => {
    // 1. libvips runtime constraints active on startup
    assert.equal(sharp.concurrency(), 1);
    assert.equal(sharp.cache().memory.max, 0);

    // 2. Dockerfile preloads libjemalloc2 with fast page decay + V8 heap cap
    const dockerSrc = fs.readFileSync(new URL('./Dockerfile', import.meta.url), 'utf8');
    assert.ok(dockerSrc.includes('libjemalloc2'), 'Dockerfile must install libjemalloc2');
    assert.ok(dockerSrc.includes('LD_PRELOAD=/usr/local/lib/libjemalloc.so.2'), 'Dockerfile must preload jemalloc');
    assert.ok(dockerSrc.includes('dirty_decay_ms:1000'), 'Dockerfile must configure fast jemalloc decay');
    assert.ok(dockerSrc.includes('--max-old-space-size=160'), 'Dockerfile must cap V8 old space');

    // 3. Memory pressure evaluator + ByteLruCache.clear()
    const MB = 1024 * 1024;
    assert.equal(evaluateMemoryPressure(200 * MB, { softLimitMb: 300, hardLimitMb: 380 }), 'ok');
    assert.equal(evaluateMemoryPressure(310 * MB, { softLimitMb: 300, hardLimitMb: 380 }), 'evict');
    assert.equal(evaluateMemoryPressure(385 * MB, { softLimitMb: 300, hardLimitMb: 380 }), 'reject');

    const cache = new ByteLruCache(1024);
    cache.set('a', Buffer.alloc(100), 100, 60_000);
    assert.equal(cache.totalBytes, 100);
    cache.clear();
    assert.equal(cache.totalBytes, 0);
    assert.equal(cache.map.size, 0);

    // 4. Giant >4.5MP unresized scan routes away from high-RAM libaom AVIF to WebP in auto mode
    assert.equal(AVIF_AUTO_MAX_PIXELS, 4_500_000);
    const bigPng = await sharp({
      create: { width: 2000, height: 2500, channels: 3, background: { r: 240, g: 240, b: 240 } },
    })
      .png({ compressionLevel: 0 })
      .toBuffer();
    const bigRes = await compressImageBuffer(bigPng, 'png', { q: 65, fmt: 'auto', trim: '0', autobw: '0', adaptive: '0' });
    assert.equal(bigRes.ext, 'webp', 'Images >4.5MP in auto mode must route to WebP to prevent libaom OOM spikes');

    // 5. Streaming onSliceReady callback emits slices immediately without retaining Buffers in return array
    const tallPng = await sharp(makeNoisyColorBuffer(400, 5000), {
      raw: { width: 400, height: 5000, channels: 3 },
    })
      .png({ compressionLevel: 1 })
      .toBuffer();
    const streamed = [];
    const meta = await compressAndSliceForBundle(tallPng, 'png', '001', {
      w: 400,
      q: 65,
      fmt: 'auto',
      maxSliceHeight: 2000,
      onSliceReady: async (slice) => {
        assert.ok(Buffer.isBuffer(slice.buffer) && slice.buffer.length > 0);
        streamed.push(slice.filename);
      },
    });
    assert.ok(streamed.length >= 2, `Expected >=2 streamed slices, got ${streamed.length}`);
    assert.equal(meta.length, streamed.length);
    for (const m of meta) {
      assert.equal('buffer' in m, false, 'Return metadata must not retain slice Buffers when onSliceReady is used');
    }
  });

  it('remote debug telemetry endpoints scrub secrets, enforce auth, cap memory, and return DBG reference IDs', async () => {
    // 1. Secret scrubber masks Bearer, GitHub PAT, Google API key, update key, cf_clearance, and proxy headers
    const dirty =
      'Authorization: Bearer sk_live_secret1234567890 ghp_abcdefghijklmnopqrstuvwxyz123456 ' +
      'AIzaSyTestKey12345678901234567890 cf_clearance=supersecretcookie123 X-Proxy-Key: myproxykey999';
    const clean = scrubSensitiveText(dirty);
    assert.equal(clean.includes('sk_live_secret'), false);
    assert.equal(clean.includes('ghp_abc'), false);
    assert.equal(clean.includes('AIzaSyTestKey'), false);
    assert.equal(clean.includes('supersecretcookie'), false);
    assert.equal(clean.includes('myproxykey999'), false);

    // 2. Bounded ring store evicts oldest and enforces per-install auto rate limit
    const store = new DebugReportStore({ maxReports: 2 });
    const r1 = store.ingest({ mode: 'auto', category: 'download', summary: 'err1', installationId: 'dev1' });
    const r2 = store.ingest({ mode: 'auto', category: 'download', summary: 'err2', installationId: 'dev1' });
    const r3 = store.ingest({ mode: 'manual', category: 'download', summary: 'err3', installationId: 'dev1' });
    assert.match(r1.id, /^DBG-[A-F0-9]{6}$/);
    assert.equal(store.get(r1.id), null, 'Oldest report must be evicted when maxReports=2');
    assert.equal(store.get(r3.id)?.summary, 'err3');
    assert.equal(store.list().map((x) => x.id)[0], r3.id);

    // 3. HTTP POST /korotomi-debug/report rejects unauthenticated, accepts update key, and GET retrieves full report
    debugReportStore.clear();
    const invoke = async (method, url, headers = {}, bodyObj = null) => {
      const payload = bodyObj ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
      const req = new Readable({
        read() {
          if (payload) this.push(payload);
          this.push(null);
        },
      });
      req.method = method;
      req.url = url;
      req.headers = { host: 'localhost', ...headers };
      let status = 0;
      let outHeaders = {};
      const outChunks = [];
      const res = {
        headersSent: false,
        writableEnded: false,
        writeHead(code, h) {
          status = code;
          outHeaders = h || {};
          this.headersSent = true;
        },
        end(chunk) {
          if (chunk) outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
          this.writableEnded = true;
        },
      };
      await handleRequest(req, res);
      return { status, headers: outHeaders, json: JSON.parse(Buffer.concat(outChunks).toString('utf8')) };
    };

    const unauth = await invoke('POST', '/korotomi-debug/report', {}, { summary: 'test' });
    assert.equal(unauth.status, 401);

    const postOk = await invoke(
      'POST',
      '/korotomi-debug/report',
      { 'x-korotomi-update-key': 'krtm_upd_9f4b2a7e8c1d5036e9a4f2c7b8103d5e' },
      {
        mode: 'manual',
        category: 'download',
        appVersion: '1.20.5',
        versionCode: 112,
        sourceName: 'Team X',
        summary: 'Download failed (18/18) Bearer secret1234567890',
        events: [{ ts: '2026-12-15T00:00:00Z', lvl: 'E', cat: 'downloader', src: 'Team X', msg: 'pages_null' }],
      },
    );
    assert.equal(postOk.status, 201);
    assert.match(postOk.json.id, /^DBG-[A-F0-9]{6}$/);

    const listRes = await invoke('GET', '/korotomi-debug/reports?category=download');
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.count, 1);
    assert.equal(listRes.json.reports[0].summary.includes('secret1234567890'), false);

    const singleRes = await invoke('GET', `/korotomi-debug/reports/${postOk.json.id}`);
    assert.equal(singleRes.status, 200);
    assert.equal(singleRes.json.events.length, 1);
    assert.equal(singleRes.json.events[0].msg, 'pages_null');

    const dockerSrc = fs.readFileSync(new URL('./Dockerfile', import.meta.url), 'utf8');
    assert.ok(dockerSrc.includes('debug-store.js'), 'Dockerfile must copy debug-store.js');
    debugReportStore.clear();
  });

  it('v2.8.0 Turbo-CBZ uses fast AVIF_EFFORT=1 and compresses a 22-page chunked [6,6,6,4] Webtoon cleanly within 512MB RAM', async () => {
    const { AVIF_EFFORT, compressAndSliceForBundleV2 } = await import('./pipeline.js');
    assert.equal(AVIF_EFFORT, 1, 'AVIF_EFFORT must default to 1 for 0.1-vCPU Render speed');

    // Generate realistic 900x4800 Webtoon page (triggers 2-slice seam-aware slicing)
    const w = 900;
    const h = 4800;
    const raw = Buffer.alloc(w * h * 3);
    for (let y = 0; y < h; y++) {
      const row = y * w * 3;
      const band = (y % 1200) < 80;
      for (let x = 0; x < w; x++) {
        const i = row + x * 3;
        if (band) {
          raw[i] = 255; raw[i + 1] = 255; raw[i + 2] = 255;
        } else {
          raw[i] = (80 + ((x + y) >> 3)) & 255;
          raw[i + 1] = (110 + (x >> 2)) & 255;
          raw[i + 2] = (160 - (y >> 4)) & 255;
        }
      }
    }
    const samplePageJpg = await sharp(raw, { raw: { width: w, height: h, channels: 3 } })
      .jpeg({ quality: 85 })
      .toBuffer();

    const chunks = [6, 6, 6, 4];
    let pageNum = 0;
    let totalOrig = 0;
    let totalComp = 0;
    let totalSlices = 0;
    const t0 = Date.now();
    for (const chunkLen of chunks) {
      for (let k = 0; k < chunkLen; k++) {
        pageNum++;
        const prefix = String(pageNum).padStart(3, '0');
        let sliceCount = 0;
        await compressAndSliceForBundleV2(samplePageJpg, 'jpeg', prefix, {
          w: 900,
          q: 65,
          fmt: 'auto',
          maxSliceHeight: 3800,
          onSliceReady: async (s) => {
            sliceCount++;
            totalComp += s.buffer.length;
            assert.ok(s.filename.startsWith(prefix), `Unexpected filename ${s.filename}`);
            assert.ok(s.buffer.length > 100, 'Slice buffer unexpectedly tiny');
          },
        });
        assert.ok(sliceCount >= 1, `Page ${prefix} produced 0 slices`);
        totalSlices += sliceCount;
        totalOrig += samplePageJpg.length;
      }
    }
    const elapsedMs = Date.now() - t0;
    const rssMb = process.memoryUsage().rss / (1024 * 1024);
    assert.equal(pageNum, 22);
    assert.ok(totalComp < totalOrig, `Expected AVIF bundle (${totalComp}) < JPEG original (${totalOrig})`);
    assert.ok(rssMb < 420, `RSS ${rssMb.toFixed(1)}MB exceeded safe Render budget`);
    assert.ok(elapsedMs < 15000, `22-page chunked encode took ${elapsedMs}ms (too slow)`);
  });
});
