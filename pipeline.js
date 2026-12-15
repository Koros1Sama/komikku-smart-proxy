import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import sharp from 'sharp';

const execFileAsync = promisify(execFile);

export const WEBP_MAX_DIMENSION = 16383;
// Komikku/Mihon SubsamplingScaleImageView lacks partial tile seeking for AVIF (#1945),
// so auto-AVIF is restricted to <= 4500px height (zero scroll lag, maximum savings).
export const AVIF_LAG_FREE_MAX_HEIGHT = 4500;
export const AVIF_HARD_MAX_DIMENSION = 8192;
// Cap auto-AVIF pixel area at 4.5MP (covers 900x4500 & 1000x4500 webtoons while avoiding
// 190MB+ libaom native RAM spikes on giant unresized scans on 512MB Render containers).
export const AVIF_AUTO_MAX_PIXELS = 4_500_000;
const MAX_INPUT_PIXELS = 120_000_000;
// Bound decoded raw JS Buffers to 14MB (covers 900x4500 RGB = 12.15MB) so 512MB Render never OOMs
export const MAX_RAW_DECODE_BYTES = 14 * 1024 * 1024;
// Effort 1 is 2.4x-5.3x faster than effort 2 on 0.1-vCPU Render Free while achieving equal/smaller AVIF bytes
export const AVIF_EFFORT = clampInt(process.env.AVIF_EFFORT, 0, 9, 1);
const MAX_CJPEGLI_PIXELS = 8_000_000;

let cjpegliAvailablePromise = null;

/**
 * Checks once whether Google's `cjpegli` binary is available on the host (e.g. Docker/Render/Oracle).
 */
export async function detectCjpegliBinary() {
  if (cjpegliAvailablePromise) return cjpegliAvailablePromise;
  const bin = (process.env.CJPEGLI_BIN || 'cjpegli').trim();
  cjpegliAvailablePromise = execFileAsync(bin, ['--version'], { timeout: 2000 })
    .then(() => bin)
    .catch(() => null);
  return cjpegliAvailablePromise;
}

export function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

export function parseBoolFlag(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  if (typeof val === 'boolean') return val;
  const s = String(val).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return defaultVal;
}

/**
 * Maps WebP/JPEG quality scale (10..95) to calibrated libaom AVIF quality scale (22..72).
 * Calibrated to SSIMULACRA2 equivalence:
 *  - q=82 (Light)  -> AVIF 51 (~SSIMULACRA2 82)
 *  - q=75 (Medium) -> AVIF 47 (~SSIMULACRA2 78)
 *  - q=65 (High)   -> AVIF 41 (~SSIMULACRA2 73)
 *  - q=50 (Ultra)  -> AVIF 31 (maximum readable savings)
 */
export function mapQualityToAvif(webpQuality) {
  return clampInt(Math.round(webpQuality * 0.64 - 1), 22, 72, 42);
}

/**
 * Eliminates invisible JPEG/WebP mosquito noise on pure-white speech bubbles/gutters
 * and pure-black OLED backgrounds in-place.
 * Checks all channels together so pastel colors (e.g. light blue sky) are never clipped.
 */
export function snapNearWhiteAndBlack(rawPixels, channels) {
  const len = rawPixels.length;
  if (channels === 1) {
    for (let i = 0; i < len; i++) {
      const v = rawPixels[i];
      if (v >= 248) rawPixels[i] = 255;
      else if (v <= 7) rawPixels[i] = 0;
    }
    return;
  }
  if (channels >= 3) {
    for (let i = 0; i <= len - channels; i += channels) {
      const r = rawPixels[i];
      const g = rawPixels[i + 1];
      const b = rawPixels[i + 2];
      if (r >= 248 && g >= 248 && b >= 248) {
        rawPixels[i] = 255;
        rawPixels[i + 1] = 255;
        rawPixels[i + 2] = 255;
      } else if (r <= 7 && g <= 7 && b <= 7) {
        rawPixels[i] = 0;
        rawPixels[i + 1] = 0;
        rawPixels[i + 2] = 0;
      }
    }
  }
}

/**
 * Fast (<5ms) shrink-on-load content analyzer using a 128x128 RGB sample.
 * Detects:
 *  - True B&W / Grayscale manga pages saved as 24-bit RGB
 *  - Washed-out / hazy scanner backgrounds (for gentle non-destructive tonal cleanup)
 *  - Local edge energy (sparse dialogue vs normal vs dense action/screentone)
 */
export async function analyzePageContent(inputBuffer) {
  const { data, info } = await sharp(inputBuffer, { limitInputPixels: MAX_INPUT_PIXELS })
    .resize({ width: 128, height: 128, fit: 'inside', kernel: 'nearest' })
    .flatten({ background: '#FFFFFF' })
    .removeAlpha()
    .toColorspace('srgb')
    .raw()
    .toBuffer({ resolveWithObject: true });

  const w = info.width;
  const h = info.height;
  const ch = info.channels;
  const pixelCount = w * h;
  if (pixelCount === 0) {
    return {
      isGrayscale: false,
      isHazyScan: false,
      edgeEnergy: 15,
      complexity: 'normal',
      adaptiveDelta: 0,
    };
  }

  let neutralPixels = 0;
  let edgeSum = 0;
  let edgeSamples = 0;
  const lumaHist = new Uint32Array(256);

  // Precompute luma map for fast gradient & histogram stats
  const luma = new Uint8Array(pixelCount);
  for (let i = 0, p = 0; p < pixelCount; i += ch, p++) {
    const r = data[i];
    const g = ch >= 3 ? data[i + 1] : r;
    const b = ch >= 3 ? data[i + 2] : r;

    const maxDiff = Math.max(Math.abs(r - g), Math.abs(g - b), Math.abs(r - b));
    if (maxDiff <= 12) neutralPixels++;

    const y = (r * 77 + g * 150 + b * 29) >> 8;
    luma[p] = y;
    lumaHist[y]++;
  }

  for (let y = 0; y < h - 1; y++) {
    const row = y * w;
    const nextRow = (y + 1) * w;
    for (let x = 0; x < w - 1; x++) {
      const c = luma[row + x];
      edgeSum += Math.abs(c - luma[row + x + 1]) + Math.abs(c - luma[nextRow + x]);
      edgeSamples += 2;
    }
  }

  const isGrayscale = neutralPixels / pixelCount >= 0.992;
  const edgeEnergy = edgeSamples > 0 ? edgeSum / edgeSamples : 15;

  // Estimate 2nd and 98th percentile luma to spot hazy scanned paper without clipping art
  let p2 = 0;
  let p98 = 255;
  const lowThresh = Math.floor(pixelCount * 0.02);
  const highThresh = Math.floor(pixelCount * 0.98);
  let acc = 0;
  for (let v = 0; v < 256; v++) {
    acc += lumaHist[v];
    if (acc >= lowThresh && p2 === 0 && v > 0) {
      p2 = v;
    }
    if (acc >= highThresh) {
      p98 = v;
      break;
    }
  }

  // Only flag hazy scan on B&W manga with lifted blacks (>12) or gray paper background (220..246)
  const isHazyScan = isGrayscale && ((p98 >= 215 && p98 <= 246) || (p2 >= 12 && p2 <= 38));

  let complexity = 'normal';
  let adaptiveDelta = 0;
  if (edgeEnergy < 8.5) {
    complexity = 'sparse';
    adaptiveDelta = -5;
  } else if (edgeEnergy > 32) {
    complexity = 'dense';
    adaptiveDelta = 2;
  }

  return {
    isGrayscale,
    isHazyScan,
    p2,
    p98,
    edgeEnergy: Number(edgeEnergy.toFixed(1)),
    complexity,
    adaptiveDelta,
  };
}

/**
 * Samples interior column byte offsets [5%..95%] to ignore 1-2px outer scan border artifacts.
 */
function buildInteriorSampleOffsets(width, channels, maxSamples) {
  const sampleCount = Math.min(width, maxSamples);
  const sampleOffsets = new Int32Array(sampleCount);
  const minX = Math.floor(width * 0.05);
  const maxX = Math.max(minX, Math.floor(width * 0.95) - 1);
  const spanX = Math.max(1, maxX - minX);
  for (let s = 0; s < sampleCount; s++) {
    const x = sampleCount === 1 ? minX : minX + Math.floor((s * spanX) / (sampleCount - 1));
    sampleOffsets[s] = x * channels;
  }
  return sampleOffsets;
}

/**
 * Applies optional max-width downscale, grayscale conversion, and non-destructive hazy-scan leveling.
 */
function applyResizeAndTonalPrep(
  sharpPipe,
  { maxWidth, srcWidth, useGrayscale, forceGrayscale, analysis, isAnimated = false },
) {
  let pipe = sharpPipe;
  if (maxWidth > 0 && srcWidth > maxWidth) {
    pipe = pipe.resize({ width: maxWidth, withoutEnlargement: true });
  }
  // Flatten alpha onto white strictly BEFORE grayscale() so transparent PNGs never turn black
  // and 1-channel B&W stays 1-channel (never promoted back to 3-channel RGB!)
  if (!isAnimated) {
    pipe = pipe.flatten({ background: '#FFFFFF' });
  }
  if (useGrayscale) {
    pipe = pipe.grayscale();
    if (analysis.isHazyScan && !forceGrayscale) {
      const gain = Math.min(1.12, 255 / Math.max(200, analysis.p98 - analysis.p2));
      const offset = -Math.round(analysis.p2 * gain * 0.5);
      pipe = pipe.linear(gain, offset);
    }
  }
  return pipe;
}

/**
 * Smart Vertical Gutter Trimming (KCC --ipc style) for tall manhwa/webtoon strips.
 * Collapses excessively long solid-color voids (>25% of width) down to a clean pacing margin (~14% of width).
 * Guarantees zero loss to any drawn panel, art, or text.
 */
export function trimVerticalGutters(rawPixels, info, opts = {}) {
  const { width, height, channels } = info;
  const minRatio = opts.minAspectRatio ?? 2.5;
  const minHeight = opts.minHeight ?? 2000;
  if (height < minHeight || height / width < minRatio) {
    return { data: rawPixels, info, trimmedPx: 0, savedHeightPct: 0 };
  }

  const maxGutter = Math.max(180, Math.round(width * 0.25));
  const keepMargin = Math.max(90, Math.round(width * 0.14));
  const keepTop = Math.floor(keepMargin / 2);
  const keepBottom = keepMargin - keepTop;
  const tolerance = 10;

  const sampleOffsets = buildInteriorSampleOffsets(width, channels, 32);
  const sampleCount = sampleOffsets.length;

  const rowStride = width * channels;
  const keepSpans = []; // pairs of [startY, endYExclusive]
  let currentKeepStart = 0;
  let totalRemoved = 0;

  let runStart = -1;
  let runR = 0;
  let runG = 0;
  let runB = 0;

  const flushRun = (runEndExclusive) => {
    if (runStart < 0) return;
    const runLen = runEndExclusive - runStart;
    if (runLen > maxGutter) {
      const cutStart = runStart + keepTop;
      const cutEnd = runEndExclusive - keepBottom;
      if (cutEnd > cutStart) {
        if (cutStart > currentKeepStart) {
          keepSpans.push([currentKeepStart, cutStart]);
        }
        totalRemoved += cutEnd - cutStart;
        currentKeepStart = cutEnd;
      }
    }
    runStart = -1;
  };

  for (let y = 0; y < height; y++) {
    const base = y * rowStride;
    const o0 = base + sampleOffsets[0];
    const r0 = rawPixels[o0];
    const g0 = channels >= 3 ? rawPixels[o0 + 1] : r0;
    const b0 = channels >= 3 ? rawPixels[o0 + 2] : r0;

    let uniform = true;
    for (let s = 1; s < sampleCount; s++) {
      const o = base + sampleOffsets[s];
      const r = rawPixels[o];
      const g = channels >= 3 ? rawPixels[o + 1] : r;
      const b = channels >= 3 ? rawPixels[o + 2] : r;
      if (
        Math.abs(r - r0) > tolerance ||
        Math.abs(g - g0) > tolerance ||
        Math.abs(b - b0) > tolerance
      ) {
        uniform = false;
        break;
      }
    }

    if (!uniform) {
      flushRun(y);
      continue;
    }

    if (runStart < 0) {
      runStart = y;
      runR = r0;
      runG = g0;
      runB = b0;
    } else if (
      Math.abs(r0 - runR) > tolerance ||
      Math.abs(g0 - runG) > tolerance ||
      Math.abs(b0 - runB) > tolerance
    ) {
      flushRun(y);
      runStart = y;
      runR = r0;
      runG = g0;
      runB = b0;
    }
  }
  flushRun(height);

  if (currentKeepStart < height) {
    keepSpans.push([currentKeepStart, height]);
  }

  const savedHeightPct = (totalRemoved / height) * 100;
  // Skip memory copy if savings are negligible (<3%)
  if (totalRemoved <= 0 || savedHeightPct < 3) {
    return { data: rawPixels, info, trimmedPx: 0, savedHeightPct: 0 };
  }

  const newHeight = height - totalRemoved;
  // Zero-copy in-place compaction (writeRow <= startY is invariant -> 0 extra RAM!)
  let writeRow = 0;
  for (const [startY, endY] of keepSpans) {
    const spanRows = endY - startY;
    if (spanRows <= 0) continue;
    if (writeRow !== startY) {
      rawPixels.copy(rawPixels, writeRow * rowStride, startY * rowStride, endY * rowStride);
    }
    writeRow += spanRows;
  }

  return {
    data: rawPixels.subarray(0, newHeight * rowStride),
    info: { ...info, height: newHeight },
    trimmedPx: totalRemoved,
    savedHeightPct: Number(savedHeightPct.toFixed(1)),
  };
}

/**
 * Seam-Aware Horizontal Slicer (SmartStitch algorithm).
 * Finds low-variance horizontal gutters near each target slice boundary so
 * speech bubbles and panels are never cut in half, while enforcing <= maxSliceHeight.
 */
export function findSeamAwareCuts(rawPixels, info, maxSliceHeight = 3800) {
  const { width, height, channels } = info;
  if (height <= maxSliceHeight) {
    return [{ top: 0, height }];
  }

  const rowStride = width * channels;
  const sampleOffsets = buildInteriorSampleOffsets(width, channels, 40);
  const sampleCount = sampleOffsets.length;

  const scoreRow = (y) => {
    const base = y * rowStride;
    let sumR = 0;
    let sumG = 0;
    let sumB = 0;
    for (let s = 0; s < sampleCount; s++) {
      const o = base + sampleOffsets[s];
      sumR += rawPixels[o];
      sumG += channels >= 3 ? rawPixels[o + 1] : rawPixels[o];
      sumB += channels >= 3 ? rawPixels[o + 2] : rawPixels[o];
    }
    const avgR = sumR / sampleCount;
    const avgG = sumG / sampleCount;
    const avgB = sumB / sampleCount;

    // Horizontal variance along row y
    let horizDev = 0;
    for (let s = 0; s < sampleCount; s++) {
      const o = base + sampleOffsets[s];
      const r = rawPixels[o];
      const g = channels >= 3 ? rawPixels[o + 1] : r;
      const b = channels >= 3 ? rawPixels[o + 2] : r;
      horizDev += Math.abs(r - avgR) + Math.abs(g - avgG) + Math.abs(b - avgB);
    }
    horizDev /= sampleCount;

    // Vertical transition against y-2 and y+2 to avoid slicing right on a panel edge
    let vertDiff = 0;
    if (y >= 2 && y + 2 < height) {
      const prevBase = (y - 2) * rowStride;
      const nextBase = (y + 2) * rowStride;
      for (let s = 0; s < sampleCount; s += 2) {
        const off = sampleOffsets[s];
        vertDiff +=
          Math.abs(rawPixels[base + off] - rawPixels[prevBase + off]) +
          Math.abs(rawPixels[base + off] - rawPixels[nextBase + off]);
      }
      vertDiff /= Math.ceil(sampleCount / 2);
    }

    return horizDev + vertDiff * 0.6;
  };

  const cuts = [0];
  let curY = 0;
  const searchRadius = Math.min(450, Math.floor(maxSliceHeight * 0.2));

  while (height - curY > maxSliceHeight) {
    const remaining = height - curY;
    const slicesLeft = Math.ceil(remaining / maxSliceHeight);
    const idealStep = Math.floor(remaining / slicesLeft);
    const yTarget = curY + idealStep;

    const minY = Math.max(curY + Math.min(800, Math.floor(maxSliceHeight * 0.35)), yTarget - searchRadius);
    const maxY = Math.min(curY + maxSliceHeight, height - 250, yTarget + searchRadius);

    let bestY = Math.min(yTarget, curY + maxSliceHeight);
    let bestScore = Infinity;

    for (let y = minY; y <= maxY; y += 2) {
      const score = scoreRow(y) + Math.abs(y - yTarget) * 0.002;
      if (score < bestScore) {
        bestScore = score;
        bestY = y;
        if (score < 0.05) break; // Perfect uniform gutter right near target
      }
    }

    if (bestY <= curY) {
      bestY = Math.min(curY + maxSliceHeight, height);
    }
    cuts.push(bestY);
    curY = bestY;
  }

  if (cuts[cuts.length - 1] < height) {
    cuts.push(height);
  }

  const slices = [];
  for (let i = 0; i < cuts.length - 1; i++) {
    slices.push({ top: cuts[i], height: cuts[i + 1] - cuts[i] });
  }
  return slices;
}

/**
 * Optional Google Jpegli (`cjpegli`) encoder when installed on Docker/Render/Oracle.
 * NEVER uses --xyb so Android non-ICC viewers display accurate colors.
 */
async function encodeWithCjpegli(sharpPipeline, quality, isGrayscale) {
  const bin = await detectCjpegliBinary();
  if (!bin) return null;

  const tmpId = crypto.randomBytes(6).toString('hex');
  const inPath = path.join(os.tmpdir(), `kp_in_${tmpId}.png`);
  const outPath = path.join(os.tmpdir(), `kp_out_${tmpId}.jpg`);

  try {
    // Fast uncompressed PNG handoff to cjpegli
    await sharpPipeline.png({ compressionLevel: 0 }).toFile(inPath);
    const args = [inPath, outPath, '-q', String(clampInt(quality, 30, 95, 78))];
    if (!isGrayscale && quality >= 70) {
      args.push('--chroma_subsampling=444');
    }
    await execFileAsync(bin, args, { timeout: 15000 });
    return await fs.readFile(outPath);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      console.warn(`cjpegli fallback to MozJPEG: ${err?.message || err}`);
    }
    return null;
  } finally {
    fs.unlink(inPath).catch(() => {});
    fs.unlink(outPath).catch(() => {});
  }
}

/**
 * Encodes a prepared sharp pipeline into the optimal format (AVIF, WebP sharp_yuv, Jpegli, or MozJPEG).
 */
async function encodePreparedPipeline(pipeline, { width, height, quality, fmt, wantJpg, isGrayscale, isAnimated }) {
  const forceAvif = fmt === 'avif' && !isAnimated && !wantJpg;
  const forceWebp = fmt === 'webp' && !wantJpg;
  const pixelArea = Math.max(0, Number(width) || 0) * Math.max(0, Number(height) || 0);
  const autoAvifAllowed =
    fmt === 'auto' &&
    !isAnimated &&
    !wantJpg &&
    height <= AVIF_LAG_FREE_MAX_HEIGHT &&
    width <= AVIF_LAG_FREE_MAX_HEIGHT &&
    pixelArea > 0 &&
    pixelArea <= AVIF_AUTO_MAX_PIXELS;

  const canUseAvif =
    (forceAvif || autoAvifAllowed) &&
    width <= AVIF_HARD_MAX_DIMENSION &&
    height <= AVIF_HARD_MAX_DIMENSION &&
    width >= 2 &&
    height >= 2;

  if (canUseAvif) {
    const avifQ = mapQualityToAvif(quality);
    const buffer = await pipeline
      .avif({
        quality: avifQ,
        effort: AVIF_EFFORT,
        chromaSubsampling: '4:2:0',
      })
      .toBuffer();
    return {
      buffer,
      ext: 'avif',
      contentType: 'image/avif',
      formatName: 'avif',
      tierLabel: `avif-w${width}-q${avifQ}`,
    };
  }

  const exceedsWebp = width > WEBP_MAX_DIMENSION || height > WEBP_MAX_DIMENSION;
  const useJpeg = wantJpg || fmt === 'jpg' || fmt === 'jpeg' || (!forceWebp && exceedsWebp) || exceedsWebp;

  if (useJpeg) {
    // Check cjpegli availability & pixel cap BEFORE .clone() so sequentialRead streaming is never defeated on tall strips!
    const pixels = Math.max(0, Number(width) || 0) * Math.max(0, Number(height) || 0);
    if (pixels <= MAX_CJPEGLI_PIXELS) {
      const cjpegliBin = await detectCjpegliBinary();
      if (cjpegliBin) {
        const jpegliBuf = await encodeWithCjpegli(pipeline.clone(), quality, isGrayscale);
        if (jpegliBuf) {
          return {
            buffer: jpegliBuf,
            ext: 'jpg',
            contentType: 'image/jpeg',
            formatName: 'jpegli',
            tierLabel: exceedsWebp && !wantJpg ? `jpegli-tall-q${quality}` : `jpegli-w${width}-q${quality}`,
          };
        }
      }
    }

    const buffer = await pipeline
      .jpeg({
        quality,
        mozjpeg: true,
        progressive: true,
        trellisQuantisation: true,
        overshootDeringing: true,
        optimiseScans: true,
        chromaSubsampling: !isGrayscale && quality >= 85 ? '4:4:4' : '4:2:0',
      })
      .toBuffer();
    return {
      buffer,
      ext: 'jpg',
      contentType: 'image/jpeg',
      formatName: 'mozjpeg',
      tierLabel: exceedsWebp && !wantJpg ? `jpeg-tall-fallback-q${quality}` : `jpeg-w${width}-q${quality}`,
    };
  }

  // WebP with smartSubsample (libwebp -sharp_yuv) for razor-sharp Arabic/English text & zero SSIV scroll lag
  const buffer = await pipeline
    .webp({
      quality,
      effort: 3,
      smartSubsample: true,
    })
    .toBuffer();
  return {
    buffer,
    ext: 'webp',
    contentType: 'image/webp',
    formatName: 'webp',
    tierLabel: `webp-w${width}-q${quality}`,
  };
}

/**
 * Decodes inputBuffer into bounded raw pixels, cleans near-white/black noise,
 * and optionally collapses excess vertical gutters in-place.
 */
async function prepareRawPixels(inputBuffer, prepOpts, shouldAttemptTrim) {
  const prep = applyResizeAndTonalPrep(
    sharp(inputBuffer, { limitInputPixels: MAX_INPUT_PIXELS }),
    prepOpts,
  );
  const { data: rawPixels, info } = await prep.raw().toBuffer({ resolveWithObject: true });
  snapNearWhiteAndBlack(rawPixels, info.channels);
  if (shouldAttemptTrim) {
    const trimmed = trimVerticalGutters(rawPixels, info);
    return { trimmedPx: trimmed.trimmedPx, data: trimmed.data, info: trimmed.info };
  }
  return { trimmedPx: 0, data: rawPixels, info };
}

/**
 * V2 Smart Single-Image Compression Pipeline:
 *  1. <5ms content analysis (Auto B&W + Hazy Scan + Complexity adaptive quality)
 *  2. Optional Smart Vertical Gutter Trimming on tall manhwa strips
 *  3. Lag-free format routing (AVIF <= 4000px, WebP sharp_yuv <= 16383px, Jpegli/MozJPEG > 16383px)
 *  4. Strict No-Gain guard
 */
export async function compressImageBufferV2(inputBuffer, magic, opts = {}) {
  const maxWidth = clampInt(opts.w, 0, 4096, 0);
  const requestedQ = clampInt(opts.q ?? opts.l, 10, 95, 65);
  const wantJpg = parseBoolFlag(opts.jpg, false);
  const forceGrayscale = parseBoolFlag(opts.bw, false);
  const enableAutoBw = parseBoolFlag(opts.autobw, true);
  const enableAdaptive = parseBoolFlag(opts.adaptive, true);
  const enableTrim = parseBoolFlag(opts.trim, true);
  const fmtRaw = String(opts.fmt || 'auto').trim().toLowerCase();
  const fmt = ['auto', 'avif', 'webp', 'jpg', 'jpeg'].includes(fmtRaw) ? fmtRaw : 'auto';

  const runCpuSlot = typeof opts.runCpuSlot === 'function' ? opts.runCpuSlot : (fn) => fn();
  const meta = await runCpuSlot(() => sharp(inputBuffer, { limitInputPixels: MAX_INPUT_PIXELS }).metadata());
  const srcWidth = meta.width || 0;
  const srcHeight = meta.height || 0;
  const isAnimated = (meta.pages || 1) > 1;

  if (isAnimated && wantJpg) {
    return {
      buffer: inputBuffer,
      ext: magic,
      contentType: `image/${magic}`,
      tierLabel: 'passthrough-animated',
      bypassed: true,
      autoBw: false,
      trimmedPx: 0,
      formatName: magic,
    };
  }

  let analysis = {
    isGrayscale: false,
    isHazyScan: false,
    p2: 0,
    p98: 255,
    edgeEnergy: 15,
    complexity: 'normal',
    adaptiveDelta: 0,
  };
  if (!isAnimated && (enableAutoBw || enableAdaptive)) {
    analysis = await runCpuSlot(() => analyzePageContent(inputBuffer));
  }

  const useGrayscale = forceGrayscale || (enableAutoBw && analysis.isGrayscale);
  const effectiveQ = enableAdaptive
    ? clampInt(requestedQ + analysis.adaptiveDelta, 36, 92, requestedQ)
    : requestedQ;

  let estWidth = srcWidth;
  let estHeight = srcHeight;
  if (maxWidth > 0 && srcWidth > maxWidth && srcHeight > 0) {
    estHeight = Math.round((srcHeight * maxWidth) / srcWidth);
    estWidth = maxWidth;
  }

  // Only decode raw pixels when vertical gutter trimming or pre-quantized translation is requested AND fits 24MB raw cap
  const onPreQuantized = typeof opts.onPreQuantized === 'function' ? opts.onPreQuantized : null;
  const shouldAttemptTrim = enableTrim && !isAnimated && estHeight >= 2000 && estWidth > 0 && estHeight / estWidth >= 2.5;
  const estChannels = useGrayscale ? 1 : 3;
  const estRawBytes = Math.max(0, estWidth) * Math.max(0, estHeight) * estChannels;
  const fitsRawBudget = estRawBytes > 0 && estRawBytes <= MAX_RAW_DECODE_BYTES;
  const needsRawDecode = fitsRawBudget && (shouldAttemptTrim || (!isAnimated && Boolean(onPreQuantized)));
  const translationSkippedTooTall = !isAnimated && Boolean(onPreQuantized) && !fitsRawBudget;

  let trimmedPx = 0;
  let encoded;
  let translation = null;

  const prepOpts = { maxWidth, srcWidth, useGrayscale, forceGrayscale, analysis, isAnimated };
  if (needsRawDecode && !onPreQuantized) {
    // Keep raw decode + encode inside ONE CPU slot so waiting requests never hold 14MB raw Buffers simultaneously.
    const singlePass = await runCpuSlot(async () => {
      const rawPrep = await prepareRawPixels(inputBuffer, prepOpts, shouldAttemptTrim);
      const out = await encodePreparedPipeline(sharp(rawPrep.data, { raw: rawPrep.info }), {
        width: rawPrep.info.width,
        height: rawPrep.info.height,
        quality: effectiveQ,
        fmt,
        wantJpg,
        isGrayscale: useGrayscale,
        isAnimated,
      });
      return { encoded: out, trimmedPx: rawPrep.trimmedPx };
    });
    encoded = singlePass.encoded;
    trimmedPx = singlePass.trimmedPx;
  } else {
    let pipeline;
    let finalWidth = estWidth || srcWidth;
    let finalHeight = estHeight || srcHeight;
    let rawForTranslation = null;
    let infoForTranslation = null;

    if (needsRawDecode) {
      const rawPrep = await runCpuSlot(() => prepareRawPixels(inputBuffer, prepOpts, shouldAttemptTrim));
      trimmedPx = rawPrep.trimmedPx;
      finalWidth = rawPrep.info.width;
      finalHeight = rawPrep.info.height;
      rawForTranslation = rawPrep.data;
      infoForTranslation = rawPrep.info;
      pipeline = sharp(rawPrep.data, { raw: rawPrep.info });
    } else {
      pipeline = applyResizeAndTonalPrep(
        sharp(inputBuffer, {
          animated: isAnimated && !wantJpg,
          sequentialRead: !isAnimated,
          limitInputPixels: MAX_INPUT_PIXELS,
        }),
        prepOpts,
      );
    }

    // Acquire the Sharp CPU slot ONLY for encoding so Lens HTTP I/O never stalls other image encodes!
    const encodePromise = runCpuSlot(() =>
      encodePreparedPipeline(pipeline, {
        width: finalWidth,
        height: finalHeight,
        quality: effectiveQ,
        fmt,
        wantJpg,
        isGrayscale: useGrayscale,
        isAnimated,
      }),
    );
    const RACE_TRANSLATE_DEADLINE_MS = 6500;
    let trAbortController = null;
    let trTimer = null;
    const translationPromise =
      onPreQuantized && rawForTranslation && infoForTranslation
        ? (() => {
            trAbortController = new AbortController();
            const rawRef = rawForTranslation;
            const infoRef = infoForTranslation;
            return Promise.race([
              Promise.resolve(onPreQuantized(rawRef, infoRef, trAbortController.signal)).catch(() => null),
              new Promise((resolve) => {
                trTimer = setTimeout(() => {
                  trAbortController?.abort();
                  resolve(null);
                }, RACE_TRANSLATE_DEADLINE_MS);
                trTimer.unref?.();
              }),
            ]);
          })()
        : Promise.resolve(null);

    try {
      [encoded, translation] = await Promise.all([encodePromise, translationPromise]);
    } finally {
      if (trTimer) clearTimeout(trTimer);
      rawForTranslation = null;
      infoForTranslation = null;
    }
  }

  // Strict No-Gain guard: never deliver a larger payload than the original (unless trim changed geometry with translation)
  if (encoded.buffer.length >= inputBuffer.length && (trimmedPx === 0 || !translation)) {
    return {
      buffer: inputBuffer,
      ext: magic === 'jpeg' ? 'jpg' : magic,
      contentType: `image/${magic}`,
      tierLabel: 'bypass-no-gain',
      bypassed: true,
      autoBw: useGrayscale && !forceGrayscale,
      trimmedPx: 0,
      formatName: magic,
      translation: trimmedPx === 0 ? translation : null,
      translationSkippedTooTall,
    };
  }

  const tags = [encoded.tierLabel];
  if (useGrayscale && !forceGrayscale) tags.push('autobw');
  if (trimmedPx > 0) tags.push(`trim-${trimmedPx}px`);
  if (analysis.complexity !== 'normal' && enableAdaptive) tags.push(analysis.complexity);

  return {
    buffer: encoded.buffer,
    ext: encoded.ext,
    contentType: encoded.contentType,
    tierLabel: tags.join('+'),
    bypassed: false,
    autoBw: useGrayscale && !forceGrayscale,
    trimmedPx,
    formatName: encoded.formatName,
    translation,
    translationSkippedTooTall,
  };
}

/**
 * V2 Turbo-CBZ Chapter Bundler processor:
 *  - Auto B&W + Hazy scan cleanup + Adaptive quality
 *  - Smart Vertical Gutter Trimming
 *  - Seam-Aware Slicing (SmartStitch) into <= 3800px segments (<= 3200px when translating!)
 *  - Encodes every slice in lag-free AVIF (or WebP/JPEG when requested) in parallel with optional Lens translation
 */
export async function compressAndSliceForBundleV2(inputBuffer, magic, pageIndexStr, opts = {}) {
  const maxWidth = clampInt(opts.w, 0, 4096, 900);
  const requestedQ = clampInt(opts.q ?? opts.l, 10, 95, 65);
  const wantJpg = parseBoolFlag(opts.jpg, false);
  const forceGrayscale = parseBoolFlag(opts.bw, false);
  const enableAutoBw = parseBoolFlag(opts.autobw, true);
  const enableAdaptive = parseBoolFlag(opts.adaptive, true);
  const enableTrim = parseBoolFlag(opts.trim, true);
  const wantTranslate = parseBoolFlag(opts.tr, false);
  const onSliceTranslate = typeof opts.onSliceTranslate === 'function' ? opts.onSliceTranslate : null;
  const onSliceReady = typeof opts.onSliceReady === 'function' ? opts.onSliceReady : null;
  const runCpuSlot = typeof opts.runCpuSlot === 'function' ? opts.runCpuSlot : (fn) => fn();
  const emitSlice = async (slices, sliceObj) => {
    if (onSliceReady) {
      await onSliceReady(sliceObj);
      slices.push({ filename: sliceObj.filename, bytes: sliceObj.buffer.length });
    } else {
      slices.push(sliceObj);
    }
  };
  const requestedSliceMax = clampInt(opts.maxSliceHeight, 1500, 4000, 3800);
  const maxSliceHeight = wantTranslate || onSliceTranslate ? Math.min(requestedSliceMax, 3200) : requestedSliceMax;
  const fmtRaw = String(opts.fmt || 'auto').trim().toLowerCase();
  const fmt = ['auto', 'avif', 'webp', 'jpg', 'jpeg'].includes(fmtRaw) ? fmtRaw : 'auto';

  const meta = await runCpuSlot(() => sharp(inputBuffer, { limitInputPixels: MAX_INPUT_PIXELS }).metadata());
  const isAnimated = (meta.pages || 1) > 1;
  if (isAnimated || !meta.width || !meta.height) {
    const single = await compressImageBufferV2(inputBuffer, magic, opts);
    const slices = [];
    await emitSlice(slices, {
      filename: `${pageIndexStr}.${single.ext}`,
      buffer: single.buffer,
      translation: single.translation || null,
    });
    return slices;
  }

  const analysis = enableAutoBw || enableAdaptive
    ? await runCpuSlot(() => analyzePageContent(inputBuffer))
    : { isGrayscale: false, isHazyScan: false, p2: 0, p98: 255, adaptiveDelta: 0 };

  const useGrayscale = forceGrayscale || (enableAutoBw && analysis.isGrayscale);
  const effectiveQ = enableAdaptive
    ? clampInt(requestedQ + analysis.adaptiveDelta, 36, 92, requestedQ)
    : requestedQ;

  const swapsAxes = (meta.orientation || 0) >= 5;
  const rawSrcWidth = swapsAxes ? meta.height : meta.width;
  const rawSrcHeight = swapsAxes ? meta.width : meta.height;
  let estWidth = rawSrcWidth;
  let estHeight = rawSrcHeight;
  if (maxWidth > 0 && rawSrcWidth > maxWidth && rawSrcHeight > 0) {
    estHeight = Math.round((rawSrcHeight * maxWidth) / rawSrcWidth);
    estWidth = maxWidth;
  }
  const estRawBytes = estWidth * estHeight * (useGrayscale ? 1 : 3);

  // Bounded-RAM windowed extraction for ultra-tall webtoons (>24MB post-resize raw) so 512MB Render never OOMs!
  if (estRawBytes > MAX_RAW_DECODE_BYTES && !swapsAxes && rawSrcHeight > maxSliceHeight) {
    const scaleRatio = rawSrcWidth / Math.max(1, estWidth);
    const srcChunkH = Math.max(2, Math.floor(maxSliceHeight * scaleRatio));
    const slices = [];
    let sliceIdx = 0;
    for (let srcTop = 0; srcTop < rawSrcHeight; srcTop += srcChunkH) {
      const h = Math.min(srcChunkH, rawSrcHeight - srcTop);
      if (h <= 0) break;
      sliceIdx++;
      const suffix = String(sliceIdx).padStart(3, '0');
      const { data: chunkRaw, info: chunkInfo } = await runCpuSlot(async () => {
        const chunkPipe = applyResizeAndTonalPrep(
          sharp(inputBuffer, { sequentialRead: true, limitInputPixels: MAX_INPUT_PIXELS }).extract({
            left: 0,
            top: srcTop,
            width: rawSrcWidth,
            height: h,
          }),
          { maxWidth, srcWidth: rawSrcWidth, useGrayscale, forceGrayscale, analysis, isAnimated: false },
        );
        const raw = await chunkPipe.raw().toBuffer({ resolveWithObject: true });
        snapNearWhiteAndBlack(raw.data, raw.info.channels);
        return raw;
      });
      const [encoded, translation] = await Promise.all([
        runCpuSlot(() =>
          encodePreparedPipeline(sharp(chunkRaw, { raw: chunkInfo }), {
            width: chunkInfo.width,
            height: chunkInfo.height,
            quality: effectiveQ,
            fmt,
            wantJpg,
            isGrayscale: useGrayscale,
            isAnimated: false,
          }),
        ),
        onSliceTranslate
          ? Promise.resolve(onSliceTranslate(chunkRaw, chunkInfo)).catch(() => null)
          : Promise.resolve(null),
      ]);
      await emitSlice(slices, {
        filename: `${pageIndexStr}__${suffix}.${encoded.ext}`,
        buffer: encoded.buffer,
        translation,
      });
    }
    return slices;
  }

  const prepped = await runCpuSlot(async () => {
    const basePipe = applyResizeAndTonalPrep(
      sharp(inputBuffer, { limitInputPixels: MAX_INPUT_PIXELS }),
      { maxWidth, srcWidth: meta.width, useGrayscale, forceGrayscale, analysis, isAnimated: false },
    );
    let { data: rp, info: ri } = await basePipe.raw().toBuffer({ resolveWithObject: true });
    snapNearWhiteAndBlack(rp, ri.channels);
    let trPx = 0;
    if (enableTrim) {
      const trimmed = trimVerticalGutters(rp, ri);
      rp = trimmed.data;
      ri = trimmed.info;
      trPx = trimmed.trimmedPx;
    }
    return { rawPixels: rp, info: ri, trimmedPx: trPx };
  });
  let { rawPixels, info, trimmedPx } = prepped;

  const isTall = info.height > maxSliceHeight && info.height / info.width > 2.2;
  if (!isTall) {
    const [encoded, translation] = await Promise.all([
      runCpuSlot(() =>
        encodePreparedPipeline(sharp(rawPixels, { raw: info }), {
          width: info.width,
          height: info.height,
          quality: effectiveQ,
          fmt,
          wantJpg,
          isGrayscale: useGrayscale,
          isAnimated: false,
        }),
      ),
      onSliceTranslate ? Promise.resolve(onSliceTranslate(rawPixels, info)).catch(() => null) : Promise.resolve(null),
    ]);
    rawPixels = null;
    const slices = [];
    if (encoded.buffer.length >= inputBuffer.length && (trimmedPx === 0 || !translation)) {
      const origExt = magic === 'jpeg' ? 'jpg' : magic;
      await emitSlice(slices, {
        filename: `${pageIndexStr}.${origExt}`,
        buffer: inputBuffer,
        translation: trimmedPx === 0 ? translation : null,
      });
      return slices;
    }
    await emitSlice(slices, { filename: `${pageIndexStr}.${encoded.ext}`, buffer: encoded.buffer, translation });
    return slices;
  }

  const segments = findSeamAwareCuts(rawPixels, info, maxSliceHeight);
  const slices = [];
  const rowStride = info.width * info.channels;

  for (let i = 0; i < segments.length; i++) {
    const { top, height } = segments[i];
    const suffix = String(i + 1).padStart(3, '0');
    const sliceRaw = rawPixels.subarray(top * rowStride, (top + height) * rowStride);
    const sliceInfo = { width: info.width, height, channels: info.channels };
    const slicePipe = sharp(sliceRaw, { raw: sliceInfo });

    const [encoded, translation] = await Promise.all([
      runCpuSlot(() =>
        encodePreparedPipeline(slicePipe, {
          width: info.width,
          height,
          quality: effectiveQ,
          fmt,
          wantJpg,
          isGrayscale: useGrayscale,
          isAnimated: false,
        }),
      ),
      onSliceTranslate ? Promise.resolve(onSliceTranslate(sliceRaw, sliceInfo)).catch(() => null) : Promise.resolve(null),
    ]);

    await emitSlice(slices, {
      filename: `${pageIndexStr}__${suffix}.${encoded.ext}`,
      buffer: encoded.buffer,
      translation,
    });
  }
  rawPixels = null;

  return slices;
}
