export declare const PDF_LIMITS: Readonly<{ maxBytes: number; maxObjects: number; maxImages: number; maxSide: number; maxPixels: number; maxStreamBytes: number }>;
export declare function isPdf(bytes: Uint8Array): boolean;
export declare function unpredictPng(data: Uint8Array, rowBytes: number, bpp: number, height: number): Uint8Array | null;
export type PdfImage = { kind: "jpeg"; bytes: Uint8Array } | { kind: "rgba"; width: number; height: number; data: Uint8ClampedArray };
export declare function pdfImages(
  bytes: Uint8Array,
  options: { inflate: (data: Uint8Array, maxOutput: number) => Promise<Uint8Array | null> | Uint8Array | null; limits?: Partial<typeof PDF_LIMITS> },
): Promise<{ images: PdfImage[]; skipped: number; encrypted: boolean; truncated: boolean }>;
