/**
 * Thunderbird's side of QR scanning: reading attachment parts, decoding images
 * with the platform's own image decoder, and inflating PDF streams with a hard
 * output cap. The rules (limits, PDF parsing, link filtering) are in
 * qr-scan.js and pdf-images.js, which are tested under Node.
 */
import "../vendor/jsQR.js";
import { QR_LIMITS } from "./qr-scan.js";

/** The vendored jsQR attaches itself to the global object (UMD build). */
export const jsQR = globalThis.jsQR;

/** RGBA pixels via createImageBitmap, scaled down in the decoder when large. */
export async function decodeImage(bytes, kind) {
  const blob = new Blob([bytes], { type: kind === "png" ? "image/png" : "image/jpeg" });
  const probe = await createImageBitmap(blob);
  const factor = Math.max(probe.width, probe.height) / QR_LIMITS.searchSide;
  let bitmap = probe;
  if (factor > 1) {
    probe.close();
    bitmap = await createImageBitmap(blob, { resizeWidth: Math.max(1, Math.floor(probe.width / factor)), resizeHeight: Math.max(1, Math.floor(probe.height / factor)), resizeQuality: "pixelated" });
  }
  try {
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const context = canvas.getContext("2d", { willReadFrequently: true });
    context.drawImage(bitmap, 0, 0);
    const { data, width, height } = context.getImageData(0, 0, bitmap.width, bitmap.height);
    return { data, width, height };
  } finally {
    bitmap.close();
  }
}

/** zlib inflate that stops (returns null) as soon as the output would pass `maxOutput`. */
export async function inflate(data, maxOutput) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate")).getReader();
  const out = new Uint8Array(maxOutput);
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (length + value.length > maxOutput) {
        // More than the declared image needs: a bomb or junk. Stop and drop it.
        await reader.cancel().catch(() => undefined);
        return null;
      }
      out.set(value, length);
      length += value.length;
    }
  } catch {
    // Truncated or corrupt data: keep what decoded, the caller checks the length.
  }
  return length === maxOutput ? out : null;
}

/** Attachment bytes for the given part names; parts that can't be read are skipped. */
export async function readParts(messageId, partNames) {
  const files = [];
  for (const partName of partNames) {
    try {
      const file = await messenger.messages.getAttachmentFile(messageId, partName);
      if (file.size > 15 * 1024 * 1024) continue;
      files.push({ bytes: new Uint8Array(await file.arrayBuffer()) });
    } catch {
      // Not readable (detached, deleted on the server): reported as unchecked by the caller.
      files.push({ bytes: new Uint8Array(0) });
    }
  }
  return files;
}
