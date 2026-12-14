// Google Lens Arabic Image Translation engine for komikku-smart-proxy (Render).
// Produces compact overlay-only JSON (.tr.json v1) matching Korotomi's native Canvas renderer.

import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { URL } from 'node:url';
import sharp from 'sharp';
import {
  encodeLensTranslateRequest,
  decodeLensTranslateResponse,
  extractLineText,
} from './lens-proto.js';

const gunzipAsync = promisify(zlib.gunzip);
const inflateAsync = promisify(zlib.inflate);

const DEFAULT_LENS_ENDPOINT = 'https://lensfrontend-pa.googleapis.com/v1/crupload';
const DEFAULT_LENS_API_KEY = 'AIzaSyDr2UxVnv_U85AbhhY8XSHSIavUW0DC-sY';
const DEFAULT_LENS_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36';
const MAX_LENS_RESPONSE_BYTES = 4 * 1024 * 1024;

// Chromium lens_bitmap_processing.cc parity: JPEG q=40, max 1.5M area & 1600px
const LENS_MAX_AREA = 1_500_000;
const LENS_MAX_DIM = 1600;
const LENS_JPEG_QUALITY = 40;

const LENS_TIMEOUT_MS = Number(process.env.LENS_TIMEOUT_MS || 11000);
const LENS_MAX_CONCURRENT = Math.max(1, Number(process.env.LENS_MAX_CONCURRENT || 3));
const LENS_MAX_RETRIES = Math.max(0, Number(process.env.LENS_MAX_RETRIES || 2));

const BIDI_INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;

const lensHttpsAgent = new https.Agent({ keepAlive: true, maxSockets: 16, maxFreeSockets: 8 });
const lensHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 16, maxFreeSockets: 8 });

let lensActive = 0;
const lensWaiters = [];
function withLensSlot(fn, signal) {
  if (signal?.aborted) {
    return Promise.reject(new Error('Google Lens request aborted'));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      const idx = lensWaiters.indexOf(start);
      if (idx !== -1) {
        lensWaiters.splice(idx, 1);
        settled = true;
        reject(new Error('Google Lens request aborted while queued'));
      }
    };
    const start = () => {
      if (settled) return;
      if (signal) signal.removeEventListener('abort', onAbort);
      if (signal?.aborted) {
        settled = true;
        reject(new Error('Google Lens request aborted'));
        const next = lensWaiters.shift();
        if (next) next();
        return;
      }
      lensActive++;
      Promise.resolve()
        .then(fn)
        .then(
          (val) => {
            if (!settled) {
              settled = true;
              resolve(val);
            }
          },
          (err) => {
            if (!settled) {
              settled = true;
              reject(err);
            }
          },
        )
        .finally(() => {
          lensActive--;
          const next = lensWaiters.shift();
          if (next) next();
        });
    };
    if (lensActive < LENS_MAX_CONCURRENT) {
      start();
    } else {
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      lensWaiters.push(start);
    }
  });
}

export function cleanBidiControls(text) {
  if (!text) return '';
  return String(text).replace(BIDI_INVISIBLE_RE, '').replace(/\s+/g, ' ').trim();
}

/**
 * Returns true if the OCR text is already predominantly Arabic (prevents translating Arabic pages).
 */
export function isPredominantlyArabic(text) {
  if (!text) return false;
  let arabicCount = 0;
  let foreignCount = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      (code >= 0x0600 && code <= 0x06ff) ||
      (code >= 0x0750 && code <= 0x077f) ||
      (code >= 0x08a0 && code <= 0x08ff) ||
      (code >= 0xfb50 && code <= 0xfdff) ||
      (code >= 0xfe70 && code <= 0xfeff)
    ) {
      arabicCount++;
    } else if (
      (code >= 0x0041 && code <= 0x005a) || // A-Z
      (code >= 0x0061 && code <= 0x007a) || // a-z
      (code >= 0x0400 && code <= 0x04ff) || // Cyrillic
      (code >= 0x3040 && code <= 0x30ff) || // Hiragana/Katakana
      (code >= 0x4e00 && code <= 0x9fff) || // CJK
      (code >= 0xac00 && code <= 0xd7af)    // Hangul
    ) {
      foreignCount++;
    }
  }
  const total = arabicCount + foreignCount;
  return arabicCount >= 4 && total > 0 && arabicCount / total >= 0.55;
}

export function argbToHex(argb) {
  const v = Number(argb || 0) >>> 0;
  const r = (v >>> 16) & 0xff;
  const g = (v >>> 8) & 0xff;
  const b = v & 0xff;
  return `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${b.toString(16).padStart(2, '0')}`.toUpperCase();
}

function rgbToHex(r, g, b) {
  const cr = Math.max(0, Math.min(255, Math.round(r)));
  const cg = Math.max(0, Math.min(255, Math.round(g)));
  const cb = Math.max(0, Math.min(255, Math.round(b)));
  return `#${cr.toString(16).padStart(2, '0')}${cg.toString(16).padStart(2, '0')}${cb.toString(16).padStart(2, '0')}`.toUpperCase();
}

function medianOf(arr) {
  if (!arr.length) return 255;
  arr.sort((a, b) => a - b);
  const mid = arr.length >> 1;
  return arr.length % 2 === 0 ? Math.round((arr[mid - 1] + arr[mid]) / 2) : arr[mid];
}

/**
 * Samples the 3px outer border ring around a normalized bounding box directly on rawPixels
 * (v3 proven algorithm: flat solid fill when stddev < 14.0, otherwise keep WebP inpainted patch).
 */
export function analyzeBorderRing(rawPixels, info, box) {
  if (!rawPixels || !info || !box || info.width < 8 || info.height < 8) {
    return { isFlat: false, std: 99, hex: '#FFFFFF' };
  }
  const { width, height, channels } = info;
  const cx = box.centerX * width;
  const cy = box.centerY * height;
  const bw = box.width * width;
  const bh = box.height * height;

  const x1 = Math.max(0, Math.floor(cx - bw / 2));
  const y1 = Math.max(0, Math.floor(cy - bh / 2));
  const x2 = Math.min(width - 1, Math.ceil(cx + bw / 2));
  const y2 = Math.min(height - 1, Math.ceil(cy + bh / 2));

  const pad = 3;
  const ox1 = Math.max(0, x1 - pad);
  const oy1 = Math.max(0, y1 - pad);
  const ox2 = Math.min(width - 1, x2 + pad);
  const oy2 = Math.min(height - 1, y2 + pad);

  const rs = [];
  const gs = [];
  const bs = [];
  const stride = width * channels;
  const stepX = Math.max(1, Math.floor((ox2 - ox1) / 36));
  const stepY = Math.max(1, Math.floor((oy2 - oy1) / 20));

  const pushPixel = (px, py) => {
    const off = py * stride + px * channels;
    let r = rawPixels[off];
    let g = channels >= 3 ? rawPixels[off + 1] : r;
    let b = channels >= 3 ? rawPixels[off + 2] : r;
    if (channels === 4) {
      const a = rawPixels[off + 3];
      if (a < 255) {
        const inv = 255 - a;
        r = Math.round((r * a + 255 * inv) / 255);
        g = Math.round((g * a + 255 * inv) / 255);
        b = Math.round((b * a + 255 * inv) / 255);
      }
    }
    rs.push(r);
    gs.push(g);
    bs.push(b);
  };

  // Top & bottom strips
  for (let py = oy1; py <= Math.min(oy1 + 2, y1); py++) {
    for (let px = ox1; px <= ox2; px += stepX) pushPixel(px, py);
  }
  for (let py = Math.max(y2, oy2 - 2); py <= oy2; py++) {
    for (let px = ox1; px <= ox2; px += stepX) pushPixel(px, py);
  }
  // Left & right strips
  for (let py = y1; py <= y2; py += stepY) {
    for (let px = ox1; px <= Math.min(ox1 + 2, x1); px++) pushPixel(px, py);
    for (let px = Math.max(x2, ox2 - 2); px <= ox2; px++) pushPixel(px, py);
  }

  const n = rs.length;
  if (n < 6) return { isFlat: false, std: 99, hex: '#FFFFFF' };

  const medR = medianOf([...rs]);
  const medG = medianOf([...gs]);
  const medB = medianOf([...bs]);

  let varSum = 0;
  for (let i = 0; i < n; i++) {
    const dr = rs[i] - medR;
    const dg = gs[i] - medG;
    const db = bs[i] - medB;
    varSum += (dr * dr + dg * dg + db * db) / 3;
  }
  const std = Math.sqrt(varSum / n);
  return {
    isFlat: std < 14.0,
    std: Number(std.toFixed(2)),
    hex: rgbToHex(medR, medG, medB),
  };
}

/**
 * Computes Andrew's monotone chain convex hull on normalized [x, y] points.
 */
function convexHullNormalized(points) {
  if (points.length < 3) return points;
  const pts = points
    .map(([x, y]) => [Number(x.toFixed(4)), Number(y.toFixed(4))])
    .sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1]));

  const cross = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
  const lower = [];
  for (const p of pts) {
    while (lower.length >= 2 && cross(lower[lower.length - 2], lower[lower.length - 1], p) <= 0) {
      lower.pop();
    }
    lower.push(p);
  }
  const upper = [];
  for (let i = pts.length - 1; i >= 0; i--) {
    const p = pts[i];
    while (upper.length >= 2 && cross(upper[upper.length - 2], upper[upper.length - 1], p) <= 0) {
      upper.pop();
    }
    upper.push(p);
  }
  lower.pop();
  upper.pop();
  return lower.concat(upper);
}

function boxCornersNormalized(box, imgW = 1, imgH = 1) {
  const w = Math.max(1, imgW);
  const h = Math.max(1, imgH);
  const cxPx = box.centerX * w;
  const cyPx = box.centerY * h;
  const hwPx = (box.width * w) / 2;
  const hhPx = (box.height * h) / 2;
  const cosA = Math.cos(box.rotationZ || 0);
  const sinA = Math.sin(box.rotationZ || 0);
  const offsets = [
    [-hwPx, -hhPx],
    [hwPx, -hhPx],
    [hwPx, hhPx],
    [-hwPx, hhPx],
  ];
  return offsets.map(([dx, dy]) => [
    Math.max(0, Math.min(1, (cxPx + dx * cosA - dy * sinA) / w)),
    Math.max(0, Math.min(1, (cyPx + dx * sinA + dy * cosA) / h)),
  ]);
}

function round4(n) {
  return Number((Number.isFinite(n) ? n : 0).toFixed(4));
}

function packBox(box) {
  const deg = (box.rotationZ || 0) * (180 / Math.PI);
  return [
    round4(box.centerX),
    round4(box.centerY),
    round4(box.width),
    round4(box.height),
    Number(deg.toFixed(1)),
  ];
}

/**
 * Prepares a Chromium-parity JPEG q=40 payload directly from rawPixels (0 extra decode).
 */
export async function prepareLensJpegFromRaw(rawPixels, info) {
  const { width, height, channels } = info;
  let targetW = width;
  let targetH = height;

  if (width * height > LENS_MAX_AREA && (width > LENS_MAX_DIM || height > LENS_MAX_DIM)) {
    const areaScale = Math.sqrt(LENS_MAX_AREA / (width * height));
    const dimScale = Math.min(LENS_MAX_DIM / width, LENS_MAX_DIM / height);
    const scale = Math.min(areaScale, dimScale);
    targetW = Math.max(1, Math.round(width * scale));
    targetH = Math.max(1, Math.round(height * scale));
  }

  let pipe = sharp(rawPixels, { raw: { width, height, channels } });
  if (targetW !== width || targetH !== height) {
    pipe = pipe.resize({ width: targetW, height: targetH, fit: 'inside', withoutEnlargement: true });
  }
  const jpegBuffer = await pipe
    .flatten({ background: '#FFFFFF' })
    .jpeg({ quality: LENS_JPEG_QUALITY, mozjpeg: false })
    .toBuffer();

  return { jpegBuffer, width: targetW, height: targetH };
}

function postLensOnce(endpoint, apiKey, payloadBuf, timeoutMs, signal) {
  if (signal?.aborted) {
    return Promise.reject(new Error('Google Lens request aborted'));
  }
  return new Promise((resolve, reject) => {
    const parsed = new URL(endpoint);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;

    const req = transport.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        timeout: timeoutMs,
        signal,
        agent: isHttps ? lensHttpsAgent : lensHttpAgent,
        headers: {
          'Content-Type': 'application/x-protobuf',
          'Content-Length': payloadBuf.length,
          'X-Goog-Api-Key': apiKey,
          'User-Agent': DEFAULT_LENS_UA,
          Accept: '*/*',
          'Accept-Encoding': 'gzip, deflate',
        },
      },
      (res) => {
        const chunks = [];
        let receivedBytes = 0;
        res.on('data', (c) => {
          receivedBytes += c.length;
          if (receivedBytes > MAX_LENS_RESPONSE_BYTES) {
            res.destroy();
            req.destroy();
            const sizeErr = new Error('Google Lens response exceeded max byte cap');
            sizeErr.nonRetryable = true;
            reject(sizeErr);
            return;
          }
          chunks.push(c);
        });
        res.on('end', async () => {
          try {
            let body = Buffer.concat(chunks);
            const enc = String(res.headers['content-encoding'] || '').toLowerCase();
            if (enc.includes('gzip') && body.length > 0) {
              body = await gunzipAsync(body, { maxOutputLength: MAX_LENS_RESPONSE_BYTES });
            } else if (enc.includes('deflate') && body.length > 0) {
              body = await inflateAsync(body, { maxOutputLength: MAX_LENS_RESPONSE_BYTES });
            }
            resolve({
              status: res.statusCode || 502,
              headers: res.headers,
              body,
            });
          } catch (err) {
            reject(err);
          }
        });
        res.on('error', reject);
      },
    );
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Google Lens timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.write(payloadBuf);
    req.end();
  });
}

function abortableDelay(ms, signal) {
  if (signal?.aborted) return Promise.reject(new Error('Google Lens request aborted'));
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Google Lens request aborted'));
    };
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function sendLensRequestWithRetry(payloadBuf, opts = {}) {
  const endpoint = (opts.endpoint || process.env.LENS_ENDPOINT || DEFAULT_LENS_ENDPOINT).trim();
  const apiKey = (opts.apiKey || process.env.LENS_API_KEY || DEFAULT_LENS_API_KEY).trim();
  const timeoutMs = Number(opts.timeoutMs || LENS_TIMEOUT_MS);
  const maxRetries = opts.maxRetries ?? LENS_MAX_RETRIES;
  const signal = opts.signal;

  let lastErr = null;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    if (signal?.aborted) throw new Error('Google Lens request aborted');
    if (attempt > 0) {
      const delayMs = Math.min(4000, 400 * Math.pow(2, attempt - 1)) * (0.6 + 0.4 * Math.random());
      await abortableDelay(delayMs, signal);
    }
    try {
      const res = await postLensOnce(endpoint, apiKey, payloadBuf, timeoutMs, signal);
      if (res.status >= 200 && res.status < 300) {
        return res.body;
      }
      lastErr = new Error(`Google Lens HTTP ${res.status}`);
      if (![429, 500, 502, 503, 504].includes(res.status)) {
        lastErr.nonRetryable = true;
        throw lastErr;
      }
    } catch (err) {
      lastErr = err;
      if (err?.nonRetryable || signal?.aborted) throw err;
    }
  }
  throw lastErr || new Error('Google Lens request failed');
}

/**
 * Converts a decoded LensOverlayServerResponse + rawPixels into compact .tr.json v1 overlay.
 */
export function buildOverlayFromLensResponse(decoded, rawPixels, info, targetLang = 'ar') {
  const width = info?.width || 0;
  const height = info?.height || 0;

  if (!decoded || decoded.errorType !== 0) {
    return { v: 1, target: targetLang, status: 'error', srcLang: '', w: width, h: height, blocks: [] };
  }

  const paragraphs = decoded.text?.paragraphs || [];
  const deepGleams = decoded.deepGleams || [];
  const detectedLang = (decoded.text?.contentLanguage || '').toLowerCase();

  // Check source-text Arabic gate before building blocks
  const allSourceText = paragraphs
    .map((p) => p.lines.map((l) => l.text).join(' '))
    .join(' ')
    .trim();

  if (
    detectedLang === 'ar' ||
    detectedLang.startsWith('ar-') ||
    isPredominantlyArabic(allSourceText)
  ) {
    return { v: 1, target: targetLang, status: 'arabic', srcLang: 'ar', w: width, h: height, blocks: [] };
  }

  const blocks = [];
  let resolvedSrcLang = detectedLang;

  for (let pIdx = 0; pIdx < deepGleams.length; pIdx++) {
    const tr = deepGleams[pIdx];
    const para = paragraphs[pIdx];
    if (!tr || !para) continue;

    // statusCode 4 = SAME_LANGUAGE, 8 = EMPTY, 9 = NO_OP
    if (tr.statusCode === 4) {
      if ((tr.sourceLanguage || '').toLowerCase().startsWith('ar')) {
        continue;
      }
    }
    if (tr.statusCode !== 1) continue; // 1 = SUCCESS
    if (!resolvedSrcLang && tr.sourceLanguage) resolvedSrcLang = tr.sourceLanguage.toLowerCase();

    const fullTranslation = cleanBidiControls(tr.translation);
    if (!fullTranslation) continue;

    // Guard: if source lines and translated lines disagree in count, reflow full paragraph safely
    const isVertical = para.writingDirection === 2 || tr.writingDirection === 2;
    const lineCountMismatch = tr.lines.length !== para.lines.length;
    const shouldReflow = isVertical || lineCountMismatch;

    const alignStr = tr.alignment === 1 ? 'right' : tr.alignment === 2 ? 'center' : 'auto';
    const dirStr = isVertical ? 'ttb' : tr.writingDirection === 1 ? 'rtl' : 'ltr';

    const pBox = para.box || para.lines[0]?.box;
    if (!pBox || pBox.width <= 0 || pBox.height <= 0) continue;

    const pRing = analyzeBorderRing(rawPixels, info, pBox);
    const firstStyle = tr.lines[0];
    const pTextColor = firstStyle ? argbToHex(firstStyle.textColor) : '#111111';
    const pFallbackBg = firstStyle ? argbToHex(firstStyle.backgroundColor) : '#FFFFFF';
    const pBgColor = pRing.isFlat ? pRing.hex : pFallbackBg;

    const builtLines = [];
    const hullPoints = [];

    // Iterate ALL source lines so extra lines (when Lens merges lines) are STILL erased & included in hull!
    for (let lIdx = 0; lIdx < para.lines.length; lIdx++) {
      const sLine = para.lines[lIdx];
      const lBox = sLine?.box;
      if (!lBox || lBox.width <= 0 || lBox.height <= 0) continue;

      if (shouldReflow) {
        hullPoints.push(...boxCornersNormalized(lBox, width, height));
      }

      const tLine = tr.lines[lIdx] || null;
      const lineText = tLine
        ? cleanBidiControls(extractLineText(tr.translation, tLine, tr.lines[lIdx + 1]))
        : '';
      const ring = analyzeBorderRing(rawPixels, info, lBox);
      const hasPatch = Boolean(tLine?.backgroundImage?.bytes && tLine.backgroundImage.bytes.length > 0);
      const useSolid = ring.isFlat || !hasPatch;

      builtLines.push({
        text: lineText,
        box: packBox(lBox),
        bgMode: useSolid ? 'solid' : 'patch',
        bgColor: ring.isFlat ? ring.hex : (tLine ? argbToHex(tLine.backgroundColor) : pBgColor),
        textColor: tLine ? argbToHex(tLine.textColor) : pTextColor,
        patchB64: useSolid ? null : tLine.backgroundImage.bytes.toString('base64'),
        padV: useSolid ? 0 : round4(tLine.backgroundImage.verticalPadding || 0),
        padH: useSolid ? 0 : round4(tLine.backgroundImage.horizontalPadding || 0),
      });
    }

    if (builtLines.length === 0 && !shouldReflow) continue;
    if (!shouldReflow && builtLines.every((l) => !l.text)) continue;

    blocks.push({
      dir: dirStr,
      align: alignStr,
      reflow: shouldReflow,
      text: fullTranslation,
      box: packBox(pBox),
      hull: shouldReflow && pRing.isFlat ? convexHullNormalized(hullPoints) : [],
      bgMode: pRing.isFlat ? 'solid' : 'patch',
      bgColor: pBgColor,
      textColor: pTextColor,
      lines: builtLines,
    });
  }

  return {
    v: 1,
    target: targetLang,
    status: blocks.length > 0 ? 'ok' : 'empty',
    srcLang: resolvedSrcLang || '',
    w: width,
    h: height,
    blocks,
  };
}

/**
 * Translates a post-trim, post-slice rawPixels image into a compact .tr.json v1 overlay.
 * Never throws on transient Lens errors when safe=true; returns { status: 'error', blocks: [] }.
 */
export async function translateRawImageWithLens(rawPixels, info, opts = {}) {
  const targetLang = String(opts.targetLang || 'ar').trim() || 'ar';
  const signal = opts.signal;
  const runCpuSlot = typeof opts.runCpuSlot === 'function' ? opts.runCpuSlot : (fn) => fn();
  try {
    if (signal?.aborted) throw new Error('Google Lens request aborted');
    const { jpegBuffer, width, height } = await runCpuSlot(() => prepareLensJpegFromRaw(rawPixels, info));
    if (signal?.aborted) throw new Error('Google Lens request aborted');
    const reqPayload = encodeLensTranslateRequest({
      imageBytes: jpegBuffer,
      width,
      height,
      targetLanguage: targetLang,
      sourceLanguage: opts.sourceLang || '',
    });
    const respBytes = await withLensSlot(() => sendLensRequestWithRetry(reqPayload, opts), signal);
    if (signal?.aborted) throw new Error('Google Lens request aborted');
    const decoded = decodeLensTranslateResponse(respBytes);
    return buildOverlayFromLensResponse(decoded, rawPixels, info, targetLang);
  } catch (err) {
    if (opts.rethrow) throw err;
    return {
      v: 1,
      target: targetLang,
      status: 'error',
      error: err?.message || 'Lens translation failed',
      srcLang: '',
      w: info?.width || 0,
      h: info?.height || 0,
      blocks: [],
    };
  }
}
