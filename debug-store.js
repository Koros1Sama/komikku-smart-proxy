import crypto from 'node:crypto';

export const MAX_DEBUG_REPORT_BYTES = 48 * 1024;
export const MAX_DEBUG_STORE_REPORTS = 80;
export const MAX_DEBUG_STORE_BYTES = 2 * 1024 * 1024;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_AUTO_PER_WINDOW = 15;
const MAX_MANUAL_PER_WINDOW = 30;
const MAX_TRACKED_INSTALLS = 256;

/**
 * Masks tokens, cookies, API keys, and proxy credentials before storing any diagnostic text.
 */
export function scrubSensitiveText(raw) {
  if (raw === null || raw === undefined) return '';
  let text = String(raw);
  text = text.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]');
  text = text.replace(/\b(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '[REDACTED_GH]');
  text = text.replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_API_KEY]');
  text = text.replace(/\bkrtm_upd_[a-f0-9]{16,}\b/gi, '[REDACTED_UPDATE_KEY]');
  text = text.replace(/(cf_clearance=)[^;\s"']+/gi, '$1[REDACTED]');
  text = text.replace(/((?:x-proxy-key|x-korotomi-update-key|authorization|cookie|x-goog-api-key)\s*[:=]\s*)[^\r\n,;"'}]+/gi, '$1[REDACTED]');
  return text;
}

function cleanString(val, maxLen) {
  if (val === null || val === undefined) return '';
  return scrubSensitiveText(String(val)).trim().slice(0, maxLen);
}

function sanitizeEvents(rawEvents) {
  if (!Array.isArray(rawEvents)) return [];
  const out = [];
  const slice = rawEvents.slice(-250);
  for (const ev of slice) {
    if (typeof ev === 'string') {
      const cleaned = cleanString(ev, 400);
      if (cleaned) out.push(cleaned);
    } else if (ev && typeof ev === 'object') {
      out.push({
        ts: cleanString(ev.ts || ev.timestampUtc || '', 40),
        lvl: cleanString(ev.lvl || ev.level || 'I', 12),
        cat: cleanString(ev.cat || ev.category || 'app', 32),
        src: cleanString(ev.src || ev.source || '', 80),
        msg: cleanString(ev.msg || ev.message || '', 360),
      });
    }
  }
  return out;
}

/**
 * Bounded in-memory diagnostic report store with per-installation sliding-window rate limits.
 * Designed for 512MB Render Free containers (strictly <= 2MB total RAM).
 */
export class DebugReportStore {
  constructor({
    maxReports = MAX_DEBUG_STORE_REPORTS,
    maxTotalBytes = MAX_DEBUG_STORE_BYTES,
    nowFn = () => Date.now(),
  } = {}) {
    this.maxReports = maxReports;
    this.maxTotalBytes = maxTotalBytes;
    this.nowFn = nowFn;
    this.reports = [];
    this.byId = new Map();
    this.totalBytes = 0;
    this.rateWindows = new Map();
  }

  checkRateLimit(installKey, mode) {
    const now = this.nowFn();
    const limit = mode === 'manual' ? MAX_MANUAL_PER_WINDOW : MAX_AUTO_PER_WINDOW;
    if (this.rateWindows.size >= MAX_TRACKED_INSTALLS && !this.rateWindows.has(installKey)) {
      for (const [k, stamps] of this.rateWindows.entries()) {
        if (stamps.every((t) => now - t > RATE_WINDOW_MS)) this.rateWindows.delete(k);
      }
      if (this.rateWindows.size >= MAX_TRACKED_INSTALLS) {
        const oldestKey = this.rateWindows.keys().next().value;
        if (oldestKey !== undefined) this.rateWindows.delete(oldestKey);
      }
    }
    const existing = (this.rateWindows.get(installKey) || []).filter((t) => now - t <= RATE_WINDOW_MS);
    if (existing.length >= limit) {
      this.rateWindows.set(installKey, existing);
      return false;
    }
    existing.push(now);
    this.rateWindows.set(installKey, existing);
    return true;
  }

  ingest(payload) {
    const mode = String(payload?.mode || 'manual').toLowerCase() === 'auto' ? 'auto' : 'manual';
    const installKey = cleanString(payload?.installationId || 'anonymous', 64) || 'anonymous';
    if (!this.checkRateLimit(`${installKey}:${mode}`, mode)) {
      return { rateLimited: true };
    }

    const id = `DBG-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const receivedAt = new Date(this.nowFn()).toISOString();
    const report = {
      id,
      receivedAt,
      mode,
      category: cleanString(payload?.category || 'general', 40) || 'general',
      summary: cleanString(payload?.summary || 'No summary', 300),
      appVersion: cleanString(payload?.appVersion || '', 40),
      versionCode: Number.isFinite(Number(payload?.versionCode)) ? Number(payload.versionCode) : 0,
      androidSdk: Number.isFinite(Number(payload?.androidSdk)) ? Number(payload.androidSdk) : 0,
      deviceModel: cleanString(payload?.deviceModel || '', 64),
      installationId: installKey,
      sourceName: cleanString(payload?.sourceName || '', 80),
      sourceId: cleanString(payload?.sourceId || '', 40),
      errorType: cleanString(payload?.errorType || '', 80),
      stackTrace: cleanString(payload?.stackTrace || '', 6000),
      extensionsSummary: cleanString(payload?.extensionsSummary || '', 3000),
      events: sanitizeEvents(payload?.events),
      extraLogs: cleanString(payload?.extraLogs || '', 16000),
    };

    const approxBytes = Buffer.byteLength(JSON.stringify(report), 'utf8');
    while (
      this.reports.length > 0 &&
      (this.reports.length >= this.maxReports || this.totalBytes + approxBytes > this.maxTotalBytes)
    ) {
      const oldest = this.reports.shift();
      this.byId.delete(oldest.report.id);
      this.totalBytes = Math.max(0, this.totalBytes - oldest.approxBytes);
    }

    const entry = { report, approxBytes };
    this.reports.push(entry);
    this.byId.set(id, entry);
    this.totalBytes += approxBytes;

    return { rateLimited: false, id, receivedAt, approxBytes, report };
  }

  list({ limit = 30, category = '', mode = '', install = '', full = false } = {}) {
    const cap = Math.max(1, Math.min(this.maxReports, Number(limit) || 30));
    const catFilter = String(category || '').trim().toLowerCase();
    const modeFilter = String(mode || '').trim().toLowerCase();
    const installFilter = String(install || '').trim().toLowerCase();

    const matched = [];
    for (let i = this.reports.length - 1; i >= 0 && matched.length < cap; i--) {
      const r = this.reports[i].report;
      if (catFilter && r.category.toLowerCase() !== catFilter) continue;
      if (modeFilter && r.mode.toLowerCase() !== modeFilter) continue;
      if (installFilter && !r.installationId.toLowerCase().includes(installFilter)) continue;
      matched.push(
        full
          ? r
          : {
              id: r.id,
              receivedAt: r.receivedAt,
              mode: r.mode,
              category: r.category,
              appVersion: r.appVersion,
              versionCode: r.versionCode,
              deviceModel: r.deviceModel,
              installationId: r.installationId,
              sourceName: r.sourceName,
              errorType: r.errorType,
              summary: r.summary,
              eventCount: r.events.length,
            },
      );
    }
    return matched;
  }

  get(id) {
    const entry = this.byId.get(String(id || '').trim().toUpperCase());
    return entry ? entry.report : null;
  }

  clear() {
    this.reports.length = 0;
    this.byId.clear();
    this.totalBytes = 0;
  }

  stats() {
    return {
      count: this.reports.length,
      usedKb: Number((this.totalBytes / 1024).toFixed(1)),
      maxReports: this.maxReports,
    };
  }
}
