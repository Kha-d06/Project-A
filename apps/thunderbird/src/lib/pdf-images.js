/**
 * Embedded raster images in a PDF, extracted so they can be searched for QR
 * codes. Shared by the Thunderbird add-on and the desktop mail scanner.
 *
 * The PDF is untrusted input. Nothing here renders the PDF, runs its scripts
 * or follows its links. The parser only looks for image XObjects:
 *  - DCTDecode streams are returned as the JPEG they are;
 *  - FlateDecode streams with 1- or 8-bit DeviceGray, DeviceRGB, or ICCBased
 *    with 1 or 3 components, with or without PNG predictors, are decoded to
 *    RGBA pixels.
 * Anything else (JPX, JBIG2, CCITT, indexed colour, several filters, encrypted
 * files) is counted as skipped, never guessed at.
 *
 * Limits are applied before memory is committed:
 *  - file size and object count;
 *  - image width, height and pixel count;
 *  - stream size;
 *  - the inflated size: inflation stops as soon as it passes what the declared
 *    dimensions need, and the image is dropped (decompression bombs).
 *
 * Not covered: QR codes drawn as vector paths (common in generated invoices)
 * need the page to be rendered, which this deliberately doesn't do.
 */

export const PDF_LIMITS = Object.freeze({
  maxBytes: 15 * 1024 * 1024,
  maxObjects: 5000,
  maxImages: 10,
  maxSide: 4096,
  maxPixels: 12_000_000,
  maxStreamBytes: 8 * 1024 * 1024,
});

const latin1 = new TextDecoder("latin1");

/** True when the bytes start like a PDF (the header may follow up to 1 KB of junk, as readers allow). */
export function isPdf(bytes) {
  const head = latin1.decode(bytes.subarray(0, Math.min(bytes.length, 1024)));
  return head.includes("%PDF-");
}

function intIn(dict, key) {
  const m = new RegExp(`/${key}\\s+(\\d{1,9})(?![\\d.]|\\s+\\d+\\s+R)`).exec(dict);
  return m ? Number(m[1]) : null;
}

function filterOf(dict) {
  const single = /\/Filter\s*\/(\w+)/.exec(dict);
  if (single) return [single[1]];
  const list = /\/Filter\s*\[([^\]]*)\]/.exec(dict);
  if (!list) return [];
  return [...list[1].matchAll(/\/(\w+)/g)].map((m) => m[1]);
}

/** Index of "N G obj" headers, bounded, for resolving indirect colour spaces. */
function objectIndex(text, max) {
  const index = new Map();
  const header = /(\d{1,7})\s+(\d{1,5})\s+obj\b/g;
  let m;
  let count = 0;
  while ((m = header.exec(text)) && count < max) {
    index.set(`${m[1]} ${m[2]}`, m.index + m[0].length);
    count++;
  }
  return { index, truncated: count >= max };
}

function objectBody(text, index, ref) {
  const start = index.get(ref);
  if (start === undefined) return null;
  const end = text.indexOf("endobj", start);
  return text.slice(start, end < 0 ? Math.min(text.length, start + 4096) : Math.min(end, start + 4096));
}

/** Components per pixel for the image's colour space, or null if unsupported. */
function components(dict, text, index, depth = 0) {
  if (/\/ImageMask\s+true/.test(dict)) return 1;
  const direct = /\/ColorSpace\s*\/(\w+)/.exec(dict);
  if (direct) return direct[1] === "DeviceGray" || direct[1] === "CalGray" ? 1 : direct[1] === "DeviceRGB" || direct[1] === "CalRGB" ? 3 : null;
  const icc = /\/ColorSpace\s*\[\s*\/ICCBased\s+(\d+)\s+(\d+)\s+R\s*\]/.exec(dict);
  if (icc) {
    const body = objectBody(text, index, `${icc[1]} ${icc[2]}`);
    const n = body ? intIn(body, "N") : null;
    return n === 1 || n === 3 ? n : null;
  }
  const ref = /\/ColorSpace\s+(\d+)\s+(\d+)\s+R/.exec(dict);
  if (ref && depth < 2) {
    const body = objectBody(text, index, `${ref[1]} ${ref[2]}`);
    return body ? components(`/ColorSpace ${body.trim()}`, text, index, depth + 1) : null;
  }
  return null;
}

/** Undo PNG row filters (PDF /Predictor 10..15). Returns null on a bad filter byte. */
export function unpredictPng(data, rowBytes, bpp, height) {
  const out = new Uint8Array(rowBytes * height);
  let prev = new Uint8Array(rowBytes);
  for (let y = 0; y < height; y++) {
    const src = y * (rowBytes + 1);
    const type = data[src];
    const row = out.subarray(y * rowBytes, (y + 1) * rowBytes);
    for (let x = 0; x < rowBytes; x++) {
      const raw = data[src + 1 + x];
      const left = x >= bpp ? row[x - bpp] : 0;
      const up = prev[x];
      const upLeft = x >= bpp ? prev[x - bpp] : 0;
      let value;
      if (type === 0) value = raw;
      else if (type === 1) value = raw + left;
      else if (type === 2) value = raw + up;
      else if (type === 3) value = raw + ((left + up) >> 1);
      else if (type === 4) {
        const p = left + up - upLeft;
        const pa = Math.abs(p - left);
        const pb = Math.abs(p - up);
        const pc = Math.abs(p - upLeft);
        value = raw + (pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft);
      } else return null;
      row[x] = value & 0xff;
    }
    prev = row;
  }
  return out;
}

function toRgba(raw, width, height, colors, bits) {
  const rgba = new Uint8ClampedArray(width * height * 4);
  const rowBytes = Math.ceil((width * colors * bits) / 8);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      let r;
      let g;
      let b;
      if (bits === 1) {
        const bit = (raw[y * rowBytes + (x >> 3)] >> (7 - (x & 7))) & 1;
        r = g = b = bit ? 255 : 0;
      } else if (colors === 1) {
        r = g = b = raw[y * rowBytes + x];
      } else {
        const i = y * rowBytes + x * 3;
        r = raw[i];
        g = raw[i + 1];
        b = raw[i + 2];
      }
      const o = (y * width + x) * 4;
      rgba[o] = r;
      rgba[o + 1] = g;
      rgba[o + 2] = b;
      rgba[o + 3] = 255;
    }
  }
  return rgba;
}

/** Stream bytes after a "stream" keyword: by /Length when it checks out, else up to "endstream". */
function streamData(bytes, text, dict, keywordEnd) {
  let start = keywordEnd;
  if (text[start] === "\r" && text[start + 1] === "\n") start += 2;
  else if (text[start] === "\n" || text[start] === "\r") start += 1;
  else return null;
  const length = intIn(dict, "Length");
  if (length !== null && start + length <= bytes.length) {
    const after = text.slice(start + length, start + length + 12);
    if (/^\s*endstream/.test(after)) return bytes.subarray(start, start + length);
  }
  const end = text.indexOf("endstream", start);
  if (end < 0) return null;
  let stop = end;
  if (text[stop - 1] === "\n") stop--;
  if (text[stop - 1] === "\r") stop--;
  return bytes.subarray(start, Math.max(start, stop));
}

/**
 * Raster images in a PDF.
 * @param {Uint8Array} bytes the PDF file
 * @param {{ inflate: (data: Uint8Array, maxOutput: number) => Promise<Uint8Array | null> | Uint8Array | null, limits?: Partial<typeof PDF_LIMITS> }} options
 *   `inflate` must decode zlib data and give up (null or throw) as soon as the output would pass `maxOutput` bytes.
 * @returns {Promise<{ images: ({ kind: "jpeg", bytes: Uint8Array } | { kind: "rgba", width: number, height: number, data: Uint8ClampedArray })[], skipped: number, encrypted: boolean, truncated: boolean }>}
 */
export async function pdfImages(bytes, { inflate, limits: overrides = {} }) {
  const limits = { ...PDF_LIMITS, ...overrides };
  const result = { images: [], skipped: 0, encrypted: false, truncated: false };
  if (!(bytes instanceof Uint8Array) || bytes.length > limits.maxBytes || !isPdf(bytes)) {
    result.truncated = bytes?.length > limits.maxBytes;
    return result;
  }
  const text = latin1.decode(bytes);
  // Streams of an encrypted file are ciphertext; the trailer names /Encrypt.
  if (/\/Encrypt\s*(\d+\s+\d+\s+R|<<)/.test(text)) {
    result.encrypted = true;
    return result;
  }
  const { index, truncated } = objectIndex(text, limits.maxObjects);
  result.truncated = truncated;
  const seen = new Set();
  for (const [, bodyStart] of index) {
    if (result.images.length >= limits.maxImages) {
      result.truncated = true;
      break;
    }
    const streamAt = text.indexOf("stream", bodyStart);
    const objEnd = text.indexOf("endobj", bodyStart);
    if (streamAt < 0 || (objEnd >= 0 && streamAt > objEnd) || streamAt - bodyStart > 8192) continue;
    const dict = text.slice(bodyStart, streamAt);
    if (!/\/Subtype\s*\/Image\b/.test(dict)) continue;
    const width = intIn(dict, "Width");
    const height = intIn(dict, "Height");
    if (!width || !height || width > limits.maxSide || height > limits.maxSide || width * height > limits.maxPixels) {
      result.skipped++;
      continue;
    }
    const data = streamData(bytes, text, dict, streamAt + "stream".length);
    if (!data || data.length === 0 || data.length > limits.maxStreamBytes) {
      result.skipped++;
      continue;
    }
    const key = `${data.length}:${data[0]}:${data[data.length >> 1]}:${data[data.length - 1]}:${width}x${height}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const filters = filterOf(dict);
    if (filters.length === 1 && filters[0] === "DCTDecode") {
      result.images.push({ kind: "jpeg", bytes: data });
      continue;
    }
    const colors = components(dict, text, index);
    const bits = /\/ImageMask\s+true/.test(dict) ? 1 : intIn(dict, "BitsPerComponent");
    if (filters.length !== 1 || filters[0] !== "FlateDecode" || !colors || !(bits === 8 || (bits === 1 && colors === 1))) {
      result.skipped++;
      continue;
    }
    const predictor = intIn(dict, "Predictor") ?? 1;
    if (predictor !== 1 && (predictor < 10 || predictor > 15)) {
      result.skipped++;
      continue;
    }
    const rowBytes = Math.ceil((width * colors * bits) / 8);
    const expected = predictor >= 10 ? (rowBytes + 1) * height : rowBytes * height;
    let raw;
    try {
      raw = await inflate(data, expected);
    } catch {
      raw = null;
    }
    if (!raw || raw.length !== expected) {
      result.skipped++;
      continue;
    }
    if (predictor >= 10) raw = unpredictPng(raw, rowBytes, Math.max(1, (colors * bits) >> 3), height);
    if (!raw) {
      result.skipped++;
      continue;
    }
    result.images.push({ kind: "rgba", width, height, data: toRgba(raw, width, height, colors, bits) });
  }
  return result;
}
