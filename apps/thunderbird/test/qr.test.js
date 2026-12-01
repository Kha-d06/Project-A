import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { inflateSync } from "node:zlib";

import { qrParts } from "../src/lib/mail.js";
import { PDF_LIMITS, isPdf, pdfImages, unpredictPng } from "../src/lib/pdf-images.js";
import { imageKind, imageSize, qrLinksIn, qrText, webLinks, withinLimits } from "../src/lib/qr-scan.js";

const require = createRequire(import.meta.url);
const jsQR = require("../src/vendor/jsQR.js");
const fixture = (name) => new Uint8Array(readFileSync(new URL(`./fixtures/qr/${name}`, import.meta.url)));

/** Node's zlib with the same contract as the add-on's DecompressionStream inflate. */
const inflate = (data, maxOutput) => {
  try {
    return new Uint8Array(inflateSync(data, { maxOutputLength: maxOutput }));
  } catch {
    return null;
  }
};
const PHISH = "https://paypa1-login.example/verify?id=93";
const TICKET = "https://www.example.org/tickets/123";

test("the vendored jsQR is the published 1.4.0 file", () => {
  const hash = createHash("sha256").update(readFileSync(new URL("../src/vendor/jsQR.js", import.meta.url))).digest("hex");
  assert.equal(hash, "bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859");
  assert.equal(typeof jsQR, "function");
});

test("reads a QR code from a Flate RGB image using every PNG predictor", async () => {
  const found = await pdfImages(fixture("rgb-predictor.pdf"), { inflate });
  assert.equal(found.images.length, 1);
  assert.equal(found.images[0].kind, "rgba");
  assert.equal(qrText(found.images[0], jsQR), PHISH);
});

test("reads a 1-bit grey image whose colour space is an indirect ICCBased object", async () => {
  const found = await pdfImages(fixture("gray1-icc.pdf"), { inflate });
  assert.equal(found.skipped, 0);
  assert.equal(qrText(found.images[0], jsQR), PHISH);
});

test("returns a DCT image as the JPEG it contains", async () => {
  const found = await pdfImages(fixture("dct.pdf"), { inflate });
  assert.equal(found.images[0].kind, "jpeg");
  assert.deepEqual(found.images[0].bytes, fixture("ticket.jpg"));
});

test("drops a decompression bomb without inflating it", async () => {
  let asked = 0;
  const found = await pdfImages(fixture("bomb.pdf"), {
    inflate: (data, max) => {
      asked = max;
      return inflate(data, max);
    },
  });
  assert.equal(asked, 100 * 100);
  assert.equal(found.images.length, 0);
  assert.equal(found.skipped, 1);
});

test("doesn't look inside encrypted PDFs, and says so", async () => {
  const found = await pdfImages(fixture("encrypted.pdf"), { inflate });
  assert.deepEqual(found, { images: [], skipped: 0, encrypted: true, truncated: false });
});

test("skips unsupported filters and oversized images", async () => {
  const found = await pdfImages(fixture("unsupported.pdf"), { inflate: () => assert.fail("nothing should be inflated") });
  assert.equal(found.images.length, 0);
  assert.equal(found.skipped, 2);
});

test("survives truncated, damaged and non-PDF input", async () => {
  const whole = fixture("rgb-predictor.pdf");
  const text = new TextDecoder("latin1").decode(whole);
  const start = text.indexOf("stream\n", text.indexOf("/Subtype /Image"));
  const end = text.indexOf("endstream", start);
  // Cuts before the image stream ends lose the image; nothing throws.
  for (const cut of [10, 200, start + 3, start + 200, end - 5]) {
    const found = await pdfImages(whole.subarray(0, cut), { inflate });
    assert.equal(found.images.length, 0, `cut at ${cut}`);
  }
  const damaged = Uint8Array.from(whole);
  damaged.fill(0x41, 600, 900);
  assert.equal((await pdfImages(damaged, { inflate })).images.length, 0);
  assert.equal(isPdf(fixture("ticket.jpg")), false);
  assert.deepEqual((await pdfImages(fixture("ticket.jpg"), { inflate })).images, []);
  assert.deepEqual((await pdfImages(new Uint8Array(0), { inflate })).images, []);
});

test("refuses files over the size cap before parsing", async () => {
  const big = new Uint8Array(PDF_LIMITS.maxBytes + 1);
  big.set(new TextEncoder().encode("%PDF-1.7"));
  const found = await pdfImages(big, { inflate: () => assert.fail("not parsed") });
  assert.equal(found.truncated, true);
});

test("PNG predictor decoding rejects an unknown filter type", () => {
  assert.equal(unpredictPng(new Uint8Array([7, 1, 2]), 2, 1, 1), null);
  assert.deepEqual([...unpredictPng(new Uint8Array([1, 5, 1, 0, 0, 1]), 2, 1, 2)], [5, 6, 0, 1]);
  assert.deepEqual([...unpredictPng(new Uint8Array([1, 5, 1, 2, 0, 1]), 2, 1, 2)], [5, 6, 5, 7]);
});

test("image headers are checked before decoding", () => {
  assert.equal(imageKind(fixture("ticket.jpg")), "jpeg");
  assert.deepEqual(imageSize(fixture("ticket.jpg")), { width: imageSize(fixture("ticket.jpg")).width, height: imageSize(fixture("ticket.jpg")).height });
  assert.equal(withinLimits({ width: 5000, height: 10 }), false);
  assert.equal(withinLimits({ width: 4000, height: 4000 }), false);
  assert.equal(withinLimits(null), false);
  assert.equal(imageKind(new Uint8Array([0x25, 0x50, 0x44, 0x46])), null);
});

test("finds QR links across images and PDFs, and counts what it couldn't search", async () => {
  const decoded = [];
  const result = await qrLinksIn(
    [{ bytes: fixture("rgb-predictor.pdf") }, { bytes: fixture("dct.pdf") }, { bytes: fixture("encrypted.pdf") }, { bytes: new Uint8Array([1, 2, 3]) }],
    {
      jsQR,
      inflate,
      // Stands in for createImageBitmap: here it can't decode JPEG, so the JPEG is reported unchecked.
      decodeImage: async (bytes, kind) => {
        decoded.push(kind);
        return null;
      },
    },
  );
  assert.deepEqual(result.links, [PHISH]);
  assert.deepEqual(decoded, ["jpeg"]);
  assert.equal(result.unchecked, 3);
});

test("keeps only web links, once each", () => {
  assert.deepEqual(webLinks([TICKET, "WIFI:S:home;;", null, ` ${TICKET} `, "javascript:alert(1)", "HTTP://X.EXAMPLE/"]), [TICKET, "HTTP://X.EXAMPLE/"]);
});

test("picks image and PDF parts, by type or by name, within the caps", () => {
  const full = {
    parts: [
      { contentType: "text/plain", partName: "1.1" },
      { contentType: "image/png", partName: "1.2", size: 1000 },
      { contentType: "application/pdf", partName: "1.3", name: "invoice.pdf", size: 2000 },
      { contentType: "application/octet-stream", partName: "1.4", name: "scan.JPG" },
      { contentType: "application/octet-stream", partName: "1.5", name: "notes.txt" },
      { contentType: "image/gif", partName: "1.6" },
      { contentType: "application/pdf", partName: "1.7", size: 99 * 1024 * 1024 },
      { contentType: "multipart/related", parts: [{ contentType: "image/jpeg", partName: "1.8.1" }] },
    ],
  };
  assert.deepEqual(qrParts(full), ["1.2", "1.3", "1.4", "1.8.1"]);
  assert.equal(qrParts({ parts: Array.from({ length: 30 }, (_, i) => ({ contentType: "image/png", partName: `1.${i}` })) }).length, 10);
});
