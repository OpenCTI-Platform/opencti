import { ImageDefinition } from 'pdfmake/interfaces';

type PdfMakeImages = Record<string, string | ImageDefinition>;

const BASE64_DATA_URL = /^data:[^,]*;base64,/i;

/**
 * pdfmake hands images to pdfkit, which only decodes PNG and JPEG.
 * Check the magic bytes rather than the MIME type: a server can answer an
 * image URL with an HTML page, or label a WebP file as image/png.
 */
export const isPdfKitSupportedImage = (bytes: Uint8Array) => {
  const isPng = bytes.length >= 4
    && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47;
  const isJpeg = bytes.length >= 2 && bytes[0] === 0xFF && bytes[1] === 0xD8;
  return isPng || isJpeg;
};

const hasBytesAt = (bytes: Uint8Array, offset: number, expected: string) => (
  offset >= 0
  && offset + expected.length <= bytes.length
  && [...expected].every((char, i) => bytes[offset + i] === char.charCodeAt(0))
);

// A JPEG frame header (SOFn) gives pdfkit the image size: FFC0-FFCF except DHT (C4), JPG (C8) and DAC (CC).
const isJpegFrameMarker = (marker: number) => marker >= 0xC0 && marker <= 0xCF
  && marker !== 0xC4 && marker !== 0xC8 && marker !== 0xCC;

/**
 * Check the structure pdfkit reads, so a truncated or corrupt PNG or JPEG is
 * left out instead of failing the whole export: a PNG needs its IHDR chunk first
 * and its IEND chunk last, a JPEG a frame header and its end-of-image marker.
 */
export const isPdfKitDecodableImage = (bytes: Uint8Array) => {
  if (!isPdfKitSupportedImage(bytes)) return false;
  if (bytes[0] === 0x89) {
    return bytes.length >= 8 + 25 + 12 && hasBytesAt(bytes, 12, 'IHDR') && hasBytesAt(bytes, bytes.length - 8, 'IEND');
  }
  let hasFrame = false;
  let hasEnd = false;
  for (let i = 2; i < bytes.length - 1; i += 1) {
    if (bytes[i] === 0xFF) {
      if (isJpegFrameMarker(bytes[i + 1])) hasFrame = true;
      if (bytes[i + 1] === 0xD9) hasEnd = true;
    }
  }
  return hasFrame && hasEnd;
};

const blobToDataUrl = (blob: Blob) => new Promise<string>((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(reader.result as string);
  reader.onerror = () => reject(reader.error ?? new Error('Cannot read image'));
  reader.readAsDataURL(blob);
});

// Let the browser decode the formats pdfkit does not read (WebP, GIF, SVG, BMP...).
const decodeImage = (blob: Blob) => new Promise<HTMLImageElement>((resolve, reject) => {
  const objectUrl = URL.createObjectURL(blob);
  const img = new Image();
  img.onload = () => {
    URL.revokeObjectURL(objectUrl);
    if (!(img.naturalWidth || img.width) || !(img.naturalHeight || img.height)) {
      reject(new Error('Image has no dimensions'));
      return;
    }
    resolve(img);
  };
  img.onerror = () => {
    URL.revokeObjectURL(objectUrl);
    reject(new Error('Image cannot be decoded by the browser'));
  };
  img.src = objectUrl;
});

const PNG_DATA_URL_PREFIX = 'data:image/png;base64,';

// Re-encode a decoded image (WebP, GIF, SVG, BMP...) as PNG.
const rasterizeToPng = (img: HTMLImageElement) => {
  const width = img.naturalWidth || img.width;
  const height = img.naturalHeight || img.height;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('No canvas context');
  ctx.drawImage(img, 0, 0, width, height);
  const dataUrl = canvas.toDataURL('image/png');
  // Past the browser's canvas size limits, toDataURL returns "data:," instead of throwing.
  if (!dataUrl.startsWith(PNG_DATA_URL_PREFIX) || dataUrl.length <= PNG_DATA_URL_PREFIX.length) {
    throw new Error('Image cannot be converted to PNG');
  }
  return dataUrl;
};

/**
 * Turn an image source (URL, data URL, or pdfmake { url, headers } definition)
 * into a PNG or JPEG data URL pdfkit can embed.
 * Rejects when the image cannot be fetched or decoded.
 */
export const toPdfKitImage = async (src: string | ImageDefinition): Promise<string> => {
  const url = typeof src === 'string' ? src : src.url;
  const headers = typeof src === 'string' ? undefined : src.headers;
  const response = await fetch(url, headers ? { headers } : undefined);
  if (!response.ok) throw new Error(`Cannot fetch image (${response.status})`);
  const blob = await response.blob();
  const bytes = new Uint8Array(await blob.arrayBuffer());
  if (isPdfKitSupportedImage(bytes)) {
    if (!isPdfKitDecodableImage(bytes)) throw new Error('Image is truncated or corrupt');
    return BASE64_DATA_URL.test(url) ? url : blobToDataUrl(blob);
  }
  return rasterizeToPng(await decodeImage(blob));
};

/**
 * Make every image of a pdfmake images dictionary embeddable by pdfkit.
 * Images that cannot be converted are left out and their keys returned,
 * so the export goes on without them instead of failing.
 */
export const ensurePdfKitSupportedImages = async (
  images: PdfMakeImages | undefined,
  convert: (src: string | ImageDefinition) => Promise<string> = toPdfKitImage,
): Promise<{ images: PdfMakeImages; skipped: Set<string> }> => {
  const skipped = new Set<string>();
  if (!images) return { images: {}, skipped };

  const entries = await Promise.all(
    Object.entries(images).map(async ([key, value]) => {
      try {
        return [key, await convert(value)] as const;
      } catch (error) {
        const label = typeof value === 'string' ? value : value.url;
        console.warn(`[PDF] Image left out of the export: ${label.slice(0, 100)}`, error);
        skipped.add(key);
        return null;
      }
    }),
  );

  return {
    images: Object.fromEntries(entries.filter((entry) => entry !== null)),
    skipped,
  };
};

/**
 * Remove from a pdfmake content tree the image nodes that reference one of the given keys.
 */
export const removeImageNodes = <T>(content: T, keys: Set<string>): T => {
  if (keys.size === 0) return content;
  const walk = (node: unknown): unknown => {
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (node && typeof node === 'object') {
      const record = node as Record<string, unknown>;
      if (typeof record.image === 'string' && keys.has(record.image)) {
        return { text: '' };
      }
      return Object.fromEntries(Object.entries(record).map(([k, v]) => [k, walk(v)]));
    }
    return node;
  };
  return walk(content) as T;
};
