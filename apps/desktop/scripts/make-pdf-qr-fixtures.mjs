/**
 * Writes the PDF fixtures for the QR tests (apps/thunderbird/test/fixtures/qr)
 * from the PNG fixtures in apps/desktop/test/fixtures/qr. Run from apps/desktop:
 *   node scripts/make-pdf-qr-fixtures.mjs
 * The output is deterministic, so re-running it gives the same files.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import jpeg from "jpeg-js";
import { PNG } from "pngjs";

const src = (name) => PNG.sync.read(readFileSync(`test/fixtures/qr/${name}`));
const out = (name, bytes) => writeFileSync(`../thunderbird/test/fixtures/qr/${name}`, bytes);

/** A small but structurally valid PDF: objects, xref table, trailer. */
function pdf(objects, trailerExtra = "") {
  const parts = [Buffer.from("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", "latin1")];
  const offsets = [];
  let size = parts[0].length;
  objects.forEach((obj, i) => {
    offsets.push(size);
    const chunk = Buffer.concat([Buffer.from(`${i + 1} 0 obj\n`, "latin1"), ...(Array.isArray(obj) ? obj : [Buffer.from(obj, "latin1")]), Buffer.from("\nendobj\n", "latin1")]);
    parts.push(chunk);
    size += chunk.length;
  });
  const xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
  parts.push(Buffer.from(`${xref}trailer\n<< /Size ${objects.length + 1} /Root 1 0 R ${trailerExtra}>>\nstartxref\n${size}\n%%EOF\n`, "latin1"));
  return Buffer.concat(parts);
}

const page = (imageRef) => [
  "<< /Type /Catalog /Pages 2 0 R >>",
  `<< /Type /Pages /Kids [3 0 R] /Count 1 >>`,
  `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 400] /Resources << /XObject << /Im1 ${imageRef} >> >> /Contents 4 0 R >>`,
];
const contents = (() => {
  const body = "q 300 0 0 300 50 50 cm /Im1 Do Q";
  return `<< /Length ${body.length} >>\nstream\n${body}\nendstream`;
})();
const stream = (dict, data) => [Buffer.from(`<< ${dict} /Length ${data.length} >>\nstream\n`, "latin1"), data, Buffer.from("\nendstream", "latin1")];

// 1. DeviceRGB, 8 bits, Flate with PNG predictors, rows cycling through all five filter types.
{
  const img = src("phish.png");
  const rowBytes = img.width * 3;
  const raw = Buffer.alloc((rowBytes + 1) * img.height);
  let prev = Buffer.alloc(rowBytes);
  for (let y = 0; y < img.height; y++) {
    const row = Buffer.alloc(rowBytes);
    for (let x = 0; x < img.width; x++) for (let c = 0; c < 3; c++) row[x * 3 + c] = img.data[(y * img.width + x) * 4 + c];
    const type = y % 5;
    raw[y * (rowBytes + 1)] = type;
    for (let x = 0; x < rowBytes; x++) {
      const left = x >= 3 ? row[x - 3] : 0;
      const up = prev[x];
      const ul = x >= 3 ? prev[x - 3] : 0;
      let pred = 0;
      if (type === 1) pred = left;
      else if (type === 2) pred = up;
      else if (type === 3) pred = (left + up) >> 1;
      else if (type === 4) {
        const p = left + up - ul;
        const pa = Math.abs(p - left), pb = Math.abs(p - up), pc = Math.abs(p - ul);
        pred = pa <= pb && pa <= pc ? left : pb <= pc ? up : ul;
      }
      raw[y * (rowBytes + 1) + 1 + x] = (row[x] - pred) & 0xff;
    }
    prev = row;
  }
  const dict = `/Type /XObject /Subtype /Image /Width ${img.width} /Height ${img.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 3 /BitsPerComponent 8 /Columns ${img.width} >>`;
  out("rgb-predictor.pdf", pdf([...page("5 0 R"), contents, stream(dict, deflateSync(raw, { level: 9 }))]));
}

// 2. 1-bit grey through an indirect ICCBased colour space, Flate, no predictor.
{
  const img = src("phish.png");
  const rowBytes = Math.ceil(img.width / 8);
  const raw = Buffer.alloc(rowBytes * img.height);
  for (let y = 0; y < img.height; y++) for (let x = 0; x < img.width; x++) if (img.data[(y * img.width + x) * 4] > 127) raw[y * rowBytes + (x >> 3)] |= 0x80 >> (x & 7);
  const dict = `/Type /XObject /Subtype /Image /Width ${img.width} /Height ${img.height} /ColorSpace 6 0 R /BitsPerComponent 1 /Filter [/FlateDecode]`;
  out("gray1-icc.pdf", pdf([...page("5 0 R"), contents, stream(dict, deflateSync(raw)), "[/ICCBased 7 0 R]", stream("/N 1", Buffer.alloc(0))]));
}

// 3. DCTDecode: the stream is a JPEG.
{
  const img = src("ticket.png");
  const jpg = jpeg.encode({ data: img.data, width: img.width, height: img.height }, 95).data;
  writeFileSync("../thunderbird/test/fixtures/qr/ticket.jpg", jpg);
  const dict = `/Type /XObject /Subtype /Image /Width ${img.width} /Height ${img.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode`;
  out("dct.pdf", pdf([...page("5 0 R"), contents, stream(dict, jpg)]));
}

// 4. Decompression bomb: declares 100x100 grey, inflates to 64 MiB.
{
  const dict = "/Type /XObject /Subtype /Image /Width 100 /Height 100 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode";
  out("bomb.pdf", pdf([...page("5 0 R"), contents, stream(dict, deflateSync(Buffer.alloc(64 * 1024 * 1024), { level: 9 }))]));
}

// 5. Encrypted: the trailer names /Encrypt, so streams are ciphertext.
out("encrypted.pdf", pdf([...page("5 0 R"), contents, stream("/Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode", deflateSync(Buffer.alloc(100))), "<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>"], "/Encrypt 6 0 R /ID [<00><00>] "));

// 6. Unsupported filter (JBIG2) and an oversized declaration.
out("unsupported.pdf", pdf([...page("5 0 R"), contents, stream("/Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /JBIG2Decode", Buffer.alloc(20)), stream("/Type /XObject /Subtype /Image /Width 90000 /Height 90000 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode", deflateSync(Buffer.alloc(10)))]));
