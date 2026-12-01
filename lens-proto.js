// Pure zero-dependency Protobuf wire codec for Google Lens Overlay (crupload) API.
// Field tags match Chromium's components/lens/proto/server/lens_overlay_*.proto exactly.

import crypto from 'node:crypto';

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_LEN = 2;
const WIRE_FIXED32 = 5;

function encodeVarint(value) {
  let v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) {
    v = BigInt.asUintN(64, v);
  }
  const bytes = [];
  while (v > 0x7fn) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function encodeTag(fieldNumber, wireType) {
  return encodeVarint((fieldNumber << 3) | wireType);
}

function fieldVarint(fieldNumber, value) {
  if (value === undefined || value === null) return Buffer.alloc(0);
  return Buffer.concat([encodeTag(fieldNumber, WIRE_VARINT), encodeVarint(value)]);
}

function fieldBytes(fieldNumber, buf) {
  if (!buf || buf.length === 0) return Buffer.alloc(0);
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  return Buffer.concat([encodeTag(fieldNumber, WIRE_LEN), encodeVarint(b.length), b]);
}

function fieldString(fieldNumber, str) {
  if (str === undefined || str === null || str === '') return Buffer.alloc(0);
  return fieldBytes(fieldNumber, Buffer.from(String(str), 'utf8'));
}

function fieldMessage(fieldNumber, parts) {
  const body = Buffer.concat(parts.filter((p) => p && p.length > 0));
  if (body.length === 0) return Buffer.alloc(0);
  return Buffer.concat([encodeTag(fieldNumber, WIRE_LEN), encodeVarint(body.length), body]);
}

function randomUuid63() {
  const b = crypto.randomBytes(8);
  b[0] &= 0x7f; // keep positive signed 64-bit
  return b.readBigUInt64BE(0);
}

/**
 * Encodes a LensOverlayServerRequest for full-image OCR + translation.
 * @param {object} opts
 * @param {Buffer} opts.imageBytes JPEG (or WebP) image bytes
 * @param {number} opts.width Encoded image width in pixels
 * @param {number} opts.height Encoded image height in pixels
 * @param {string} [opts.targetLanguage='ar'] Target translation language (ISO 639-1)
 * @param {string} [opts.sourceLanguage=''] Optional source language hint (empty = auto)
 * @param {string} [opts.region='US']
 * @param {string} [opts.timeZone='America/New_York']
 * @returns {Buffer}
 */
export function encodeLensTranslateRequest({
  imageBytes,
  width,
  height,
  targetLanguage = 'ar',
  sourceLanguage = '',
  region = 'US',
  timeZone = 'America/New_York',
}) {
  const uuid = randomUuid63();
  const timeUsec = BigInt(Date.now()) * 1000n;

  const requestId = fieldMessage(3, [
    fieldVarint(1, uuid),
    fieldVarint(2, 1), // sequence_id
    fieldVarint(3, 1), // image_sequence_id
    fieldVarint(7, timeUsec),
  ]);

  const localeContext = fieldMessage(4, [
    fieldString(1, ''), // language = auto
    fieldString(2, region),
    fieldString(3, timeZone),
  ]);

  const translateFilter = fieldMessage(3, [
    fieldString(1, targetLanguage),
    sourceLanguage ? fieldString(2, sourceLanguage) : Buffer.alloc(0),
  ]);

  const appliedFilter = fieldMessage(1, [
    fieldVarint(1, 2), // LensOverlayFilterType.TRANSLATE = 2
    translateFilter,
  ]);

  const clientFilters = fieldMessage(17, [appliedFilter]);

  const renderingContext = fieldMessage(20, [
    fieldVarint(2, 14), // LensRenderingEnvironment.RENDERING_ENV_LENS_OVERLAY = 14
  ]);

  const clientContext = fieldMessage(4, [
    fieldVarint(1, 3), // Platform.PLATFORM_WEB = 3
    fieldVarint(2, 4), // Surface.SURFACE_CHROMIUM = 4
    localeContext,
    clientFilters,
    renderingContext,
  ]);

  const requestContext = fieldMessage(1, [requestId, clientContext]);

  const imagePayload = fieldMessage(1, [fieldBytes(1, imageBytes)]);
  const imageMetadata = fieldMessage(3, [
    fieldVarint(1, Math.max(1, Math.round(width))),
    fieldVarint(2, Math.max(1, Math.round(height))),
  ]);
  const imageData = fieldMessage(3, [imagePayload, imageMetadata]);

  const objectsRequest = fieldMessage(1, [requestContext, imageData]);
  return objectsRequest;
}

// ---------------------------------------------------------------------------
// Protobuf Binary Reader & Response Decoder
// ---------------------------------------------------------------------------

class ProtoReader {
  constructor(buf, start = 0, end = buf.length) {
    this.buf = buf;
    this.pos = start;
    this.end = end;
  }

  hasMore() {
    return this.pos < this.end;
  }

  readVarintBig() {
    let result = 0n;
    let shift = 0n;
    while (this.pos < this.end) {
      const byte = this.buf[this.pos++];
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return result;
      shift += 7n;
      if (shift > 70n) throw new Error('Malformed protobuf varint');
    }
    throw new Error('Truncated protobuf varint');
  }

  readVarintNumber() {
    return Number(this.readVarintBig());
  }

  readFixed32Float() {
    if (this.pos + 4 > this.end) throw new Error('Truncated protobuf fixed32');
    const val = this.buf.readFloatLE(this.pos);
    this.pos += 4;
    return val;
  }

  readBytesSlice() {
    const len = this.readVarintNumber();
    if (len < 0 || this.pos + len > this.end) throw new Error('Truncated protobuf length-delimited field');
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  readString() {
    return this.readBytesSlice().toString('utf8');
  }

  skipField(wireType) {
    if (wireType === WIRE_VARINT) {
      this.readVarintBig();
    } else if (wireType === WIRE_FIXED64) {
      if (this.pos + 8 > this.end) throw new Error('Truncated protobuf fixed64');
      this.pos += 8;
    } else if (wireType === WIRE_LEN) {
      const len = this.readVarintNumber();
      if (len < 0 || this.pos + len > this.end) throw new Error('Truncated protobuf skip LEN');
      this.pos += len;
    } else if (wireType === WIRE_FIXED32) {
      if (this.pos + 4 > this.end) throw new Error('Truncated protobuf fixed32');
      this.pos += 4;
    } else {
      throw new Error(`Unsupported protobuf wireType: ${wireType}`);
    }
  }
}

function iterateFields(buf, visitor) {
  const reader = new ProtoReader(buf);
  while (reader.hasMore()) {
    const tag = reader.readVarintNumber();
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;
    if (fieldNumber === 0) throw new Error('Invalid protobuf fieldNumber 0');
    const handled = visitor(fieldNumber, wireType, reader);
    if (!handled) reader.skipField(wireType);
  }
}

function decodeCenterRotatedBox(buf) {
  const box = {
    centerX: 0,
    centerY: 0,
    width: 0,
    height: 0,
    rotationZ: 0,
    coordinateType: 1,
  };
  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_FIXED32) { box.centerX = r.readFixed32Float(); return true; }
    if (fn === 2 && wt === WIRE_FIXED32) { box.centerY = r.readFixed32Float(); return true; }
    if (fn === 3 && wt === WIRE_FIXED32) { box.width = r.readFixed32Float(); return true; }
    if (fn === 4 && wt === WIRE_FIXED32) { box.height = r.readFixed32Float(); return true; }
    if (fn === 5 && wt === WIRE_FIXED32) { box.rotationZ = r.readFixed32Float(); return true; }
    if (fn === 6 && wt === WIRE_VARINT) { box.coordinateType = r.readVarintNumber(); return true; }
    return false;
  });
  return box;
}

function decodeGeometry(buf) {
  let boundingBox = null;
  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_LEN) {
      boundingBox = decodeCenterRotatedBox(r.readBytesSlice());
      return true;
    }
    return false;
  });
  return boundingBox;
}

function decodeTextWord(buf) {
  let plainText = '';
  let textSeparator = '';
  iterateFields(buf, (fn, wt, r) => {
    if (fn === 2 && wt === WIRE_LEN) { plainText = r.readString(); return true; }
    if (fn === 3 && wt === WIRE_LEN) { textSeparator = r.readString(); return true; }
    return false;
  });
  return { plainText, textSeparator };
}

function decodeTextLine(buf) {
  const words = [];
  let box = null;
  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_LEN) { words.push(decodeTextWord(r.readBytesSlice())); return true; }
    if (fn === 2 && wt === WIRE_LEN) { box = decodeGeometry(r.readBytesSlice()); return true; }
    return false;
  });
  return {
    text: words.map((w) => w.plainText + w.textSeparator).join('').trim(),
    box,
  };
}

function decodeTextParagraph(buf) {
  const lines = [];
  let box = null;
  let writingDirection = 0;
  let contentLanguage = '';
  iterateFields(buf, (fn, wt, r) => {
    if (fn === 2 && wt === WIRE_LEN) { lines.push(decodeTextLine(r.readBytesSlice())); return true; }
    if (fn === 3 && wt === WIRE_LEN) { box = decodeGeometry(r.readBytesSlice()); return true; }
    if (fn === 4 && wt === WIRE_VARINT) { writingDirection = r.readVarintNumber(); return true; }
    if (fn === 5 && wt === WIRE_LEN) { contentLanguage = r.readString(); return true; }
    return false;
  });
  return { lines, box, writingDirection, contentLanguage };
}

function decodeText(buf) {
  const paragraphs = [];
  let contentLanguage = '';
  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_LEN) {
      iterateFields(r.readBytesSlice(), (pfn, pwt, pr) => {
        if (pfn === 1 && pwt === WIRE_LEN) {
          paragraphs.push(decodeTextParagraph(pr.readBytesSlice()));
          return true;
        }
        return false;
      });
      return true;
    }
    if (fn === 2 && wt === WIRE_LEN) { contentLanguage = r.readString(); return true; }
    return false;
  });
  return { paragraphs, contentLanguage };
}

function decodeTranslationLine(buf) {
  let start = 0;
  let end = 0;
  let textColor = 0xff000000;
  let backgroundColor = 0xffffffff;
  const words = [];
  let backgroundImage = null;

  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_VARINT) { start = r.readVarintNumber(); return true; }
    if (fn === 2 && wt === WIRE_VARINT) { end = r.readVarintNumber(); return true; }
    if (fn === 3 && wt === WIRE_LEN) {
      iterateFields(r.readBytesSlice(), (sfn, swt, sr) => {
        if (sfn === 1 && swt === WIRE_VARINT) { textColor = Number(sr.readVarintBig() & 0xffffffffn); return true; }
        if (sfn === 2 && swt === WIRE_VARINT) { backgroundColor = Number(sr.readVarintBig() & 0xffffffffn); return true; }
        return false;
      });
      return true;
    }
    if (fn === 5 && wt === WIRE_LEN) {
      let ws = 0;
      let we = 0;
      iterateFields(r.readBytesSlice(), (wfn, wwt, wr) => {
        if (wfn === 1 && wwt === WIRE_VARINT) { ws = wr.readVarintNumber(); return true; }
        if (wfn === 2 && wwt === WIRE_VARINT) { we = wr.readVarintNumber(); return true; }
        return false;
      });
      words.push({ start: ws, end: we });
      return true;
    }
    if (fn === 9 && wt === WIRE_LEN) {
      const bgd = { bytes: null, width: 0, height: 0, verticalPadding: 0, horizontalPadding: 0, fileFormat: 0 };
      iterateFields(r.readBytesSlice(), (bfn, bwt, br) => {
        if (bfn === 1 && bwt === WIRE_LEN) { bgd.bytes = Buffer.from(br.readBytesSlice()); return true; }
        if (bfn === 2 && bwt === WIRE_VARINT) { bgd.width = br.readVarintNumber(); return true; }
        if (bfn === 3 && bwt === WIRE_VARINT) { bgd.height = br.readVarintNumber(); return true; }
        if (bfn === 4 && bwt === WIRE_FIXED32) { bgd.verticalPadding = br.readFixed32Float(); return true; }
        if (bfn === 5 && bwt === WIRE_FIXED32) { bgd.horizontalPadding = br.readFixed32Float(); return true; }
        if (bfn === 6 && bwt === WIRE_VARINT) { bgd.fileFormat = br.readVarintNumber(); return true; }
        return false;
      });
      if (bgd.bytes && bgd.bytes.length > 0) {
        backgroundImage = bgd;
      }
      return true;
    }
    return false;
  });

  return { start, end, textColor, backgroundColor, words, backgroundImage };
}

function decodeTranslationData(buf) {
  let statusCode = 0;
  let targetLanguage = '';
  let sourceLanguage = '';
  let translation = '';
  const lines = [];
  let writingDirection = 0;
  let alignment = 0;

  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_LEN) {
      iterateFields(r.readBytesSlice(), (sfn, swt, sr) => {
        if (sfn === 1 && swt === WIRE_VARINT) { statusCode = sr.readVarintNumber(); return true; }
        return false;
      });
      return true;
    }
    if (fn === 2 && wt === WIRE_LEN) { targetLanguage = r.readString(); return true; }
    if (fn === 3 && wt === WIRE_LEN) { sourceLanguage = r.readString(); return true; }
    if (fn === 4 && wt === WIRE_LEN) { translation = r.readString(); return true; }
    if (fn === 5 && wt === WIRE_LEN) { lines.push(decodeTranslationLine(r.readBytesSlice())); return true; }
    if (fn === 7 && wt === WIRE_VARINT) { writingDirection = r.readVarintNumber(); return true; }
    if (fn === 8 && wt === WIRE_VARINT) { alignment = r.readVarintNumber(); return true; }
    return false;
  });

  return {
    statusCode,
    targetLanguage,
    sourceLanguage,
    translation,
    lines,
    writingDirection,
    alignment,
  };
}

/**
 * Decodes a LensOverlayServerResponse binary protobuf payload.
 */
export function decodeLensTranslateResponse(buf) {
  let errorType = 0;
  let text = { paragraphs: [], contentLanguage: '' };
  const deepGleams = [];

  iterateFields(buf, (fn, wt, r) => {
    if (fn === 1 && wt === WIRE_LEN) {
      iterateFields(r.readBytesSlice(), (efn, ewt, er) => {
        if (efn === 1 && ewt === WIRE_VARINT) { errorType = er.readVarintNumber(); return true; }
        return false;
      });
      return true;
    }
    if (fn === 2 && wt === WIRE_LEN) {
      iterateFields(r.readBytesSlice(), (ofn, owt, or) => {
        if (ofn === 3 && owt === WIRE_LEN) {
          const decodedText = decodeText(or.readBytesSlice());
          if (decodedText.paragraphs.length > 0) {
            text.paragraphs.push(...decodedText.paragraphs);
          }
          if (!text.contentLanguage && decodedText.contentLanguage) {
            text.contentLanguage = decodedText.contentLanguage;
          }
          return true;
        }
        if (ofn === 4 && owt === WIRE_LEN) {
          let tr = null;
          iterateFields(or.readBytesSlice(), (gfn, gwt, gr) => {
            if (gfn === 10 && gwt === WIRE_LEN) {
              tr = decodeTranslationData(gr.readBytesSlice());
              return true;
            }
            return false;
          });
          deepGleams.push(tr);
          return true;
        }
        return false;
      });
      return true;
    }
    return false;
  });

  return { errorType, text, deepGleams };
}

/**
 * Reassembles a single line's translated text from UTF-16 word offsets
 * (matches Chromium CreateTranslatedLineMojomFromProto; JS strings are natively UTF-16).
 */
export function extractLineText(translation, line, nextLine) {
  if (!translation) return '';
  const words = line?.words;
  if (!Array.isArray(words) || words.length === 0) {
    const s = Math.max(0, Math.min(translation.length, line?.start || 0));
    const e = Math.max(s, Math.min(translation.length, line?.end || 0));
    return translation.slice(s, e);
  }
  const parts = [];
  for (let i = 0; i < words.length; i++) {
    const ws = Math.max(0, Math.min(translation.length, words[i].start));
    const we = Math.max(ws, Math.min(translation.length, words[i].end));
    parts.push(translation.slice(ws, we));
    if (i < words.length - 1) {
      const nextS = Math.max(we, Math.min(translation.length, words[i + 1].start));
      parts.push(translation.slice(we, nextS));
    } else if (nextLine && Array.isArray(nextLine.words) && nextLine.words.length > 0) {
      const nextS = Math.max(we, Math.min(translation.length, nextLine.words[0].start));
      parts.push(translation.slice(we, nextS));
    }
  }
  return parts.join('');
}
