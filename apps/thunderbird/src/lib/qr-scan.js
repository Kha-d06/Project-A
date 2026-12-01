/**
 * QR codes in email images and PDFs ("quishing"), found on this computer.
 * Shared rules for the Thunderbird add-on: the image decoder (createImageBitmap
 * in Thunderbird) and the QR decoder (vendored jsQR) are passed in, so this
 * file has no platform dependency and runs under `node --test`.
 *
 * The decoded text is never opened or fetched; web addresses are only checked.
 */
import { PDF_LIMITS, isPdf, pdfImages } from "./pdf-images.js";

export const QR_LIMITS = Object.freeze({
  maxImageBytes: 8 * 1024 * 1024,
  maxFiles: 10,
  maxSide: 4096,
  maxPixels: 12_000_000,
  searchSide: 1600,
});

export function imageKind(bytes) {
  if (bytes.length > 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "png";
  if (bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "jpeg";
  return null;
}

/** Width and height from the header alone, without decoding; null if unreadable. */
export function imageSize(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kind = imageKind(bytes);
  if (kind === "png") {
    if (bytes.length < 24) return null;
    return { width: view.getUint32(16), height: view.getUint32(20) };
  }
  if (kind === "jpeg") {
    let i = 2;
    while (i + 9 < bytes.length) {
      if (bytes[i] !== 0xff) return null;
      const marker = bytes[i + 1];
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        i += 2;
        continue;
      }
      const length = view.getUint16(i + 2);
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        return { width: view.getUint16(i + 7), height: view.getUint16(i + 5) };
      }
      if (length < 2) return null;
      i += 2 + length;
    }
  }
  return null;
}

export function withinLimits(size, limits = QR_LIMITS) {
  return !!size && size.width > 0 && size.height > 0 && size.width <= limits.maxSide && size.height <= limits.maxSide && size.width * size.height <= limits.maxPixels;
}

/** Nearest-neighbour scaling of RGBA pixels so the longest side is at most `side`. */
export function scaleRgba(img, side = QR_LIMITS.searchSide) {
  const factor = Math.max(img.width, img.height) / side;
  if (factor <= 1) return img;
  const width = Math.max(1, Math.floor(img.width / factor));
  const height = Math.max(1, Math.floor(img.height / factor));
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    const sy = Math.min(img.height - 1, Math.floor(y * factor));
    for (let x = 0; x < width; x++) {
      const sx = Math.min(img.width - 1, Math.floor(x * factor));
      const from = (sy * img.width + sx) * 4;
      data.set(img.data.subarray(from, from + 4), (y * width + x) * 4);
    }
  }
  return { data, width, height };
}

/** The text of a QR code in RGBA pixels, or null. */
export function qrText(img, jsQR) {
  const find = (i) => jsQR(i.data, i.width, i.height, { inversionAttempts: "attemptBoth" })?.data ?? null;
  const small = scaleRgba(img);
  return find(small) ?? (small === img || img.width * img.height > 4_000_000 ? null : find(img));
}

/** Keeps web addresses only, de-duplicated and length-capped. */
export function webLinks(texts) {
  const out = [];
  for (const raw of texts) {
    const text = String(raw ?? "").trim();
    if (/^https?:\/\//i.test(text) && !out.includes(text.slice(0, 2048))) out.push(text.slice(0, 2048));
  }
  return out;
}

/**
 * QR links in a message's image and PDF attachments.
 * @param {{ bytes: Uint8Array }[]} files attachment contents, already size-checked by the caller
 * @param {{
 *   jsQR: Function,
 *   decodeImage: (bytes: Uint8Array, kind: "png" | "jpeg") => Promise<{ data: Uint8ClampedArray, width: number, height: number } | null>,
 *   inflate: (data: Uint8Array, maxOutput: number) => Promise<Uint8Array | null>,
 * }} platform
 * @returns {Promise<{ links: string[], unchecked: number }>} `unchecked` counts files or embedded images that couldn't be searched
 */
export async function qrLinksIn(files, { jsQR, decodeImage, inflate }) {
  const texts = [];
  let unchecked = 0;
  let budget = QR_LIMITS.maxFiles;
  const fromImage = async (bytes) => {
    const kind = imageKind(bytes);
    if (!kind || bytes.length > QR_LIMITS.maxImageBytes || !withinLimits(imageSize(bytes))) {
      unchecked++;
      return;
    }
    try {
      const img = await decodeImage(bytes, kind);
      if (!img) unchecked++;
      else texts.push(qrText(img, jsQR));
    } catch {
      unchecked++;
    }
  };
  for (const file of files) {
    if (budget-- <= 0) {
      unchecked++;
      continue;
    }
    const bytes = file.bytes;
    if (isPdf(bytes)) {
      if (bytes.length > PDF_LIMITS.maxBytes) {
        unchecked++;
        continue;
      }
      const found = await pdfImages(bytes, { inflate });
      if (found.encrypted || found.truncated) unchecked++;
      unchecked += found.skipped;
      for (const image of found.images) {
        if (image.kind === "jpeg") await fromImage(image.bytes);
        else texts.push(qrText(image, jsQR));
      }
    } else {
      await fromImage(bytes);
    }
  }
  return { links: webLinks(texts), unchecked };
}
