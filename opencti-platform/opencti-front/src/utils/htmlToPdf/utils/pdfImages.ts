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

const blobToDataUrl = (blob: Blob) => new Promise<string>((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(reader.result as string);
  reader.onerror = () => reject(reader.error ?? new Error('Cannot read image'));
  reader.readAsDataURL(blob);
});

// Let the browser decode any format it knows (WebP, GIF, SVG, BMP...) and re-encode it as PNG.
const rasterizeToPng = (blob: Blob) => new Promise<string>((resolve, reject) => {
  const objectUrl = URL.createObjectURL(blob);
  const img = new Image();
  const settle = (fn: () => void) => {
    URL.revokeObjectURL(objectUrl);
    fn();
  };
  img.onload = () => settle(() => {
    try {
      const width = img.naturalWidth || img.width;
      const height = img.naturalHeight || img.height;
      if (!width || !height) throw new Error('Image has no dimensions');
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('No canvas context');
      ctx.drawImage(img, 0, 0, width, height);
      resolve(canvas.toDataURL('image/png'));
    } catch (error) {
      reject(error);
    }
  });
  img.onerror = () => settle(() => reject(new Error('Image format not decodable by the browser')));
  img.src = objectUrl;
});

/**
 * Turn an image source (URL or data URL) into a PNG or JPEG data URL pdfkit can embed.
 * Rejects when the image cannot be fetched or decoded.
 */
export const toPdfKitImage = async (src: string): Promise<string> => {
  const response = await fetch(src);
  if (!response.ok) throw new Error(`Cannot fetch image (${response.status})`);
  const blob = await response.blob();
  const header = new Uint8Array(await blob.slice(0, 4).arrayBuffer());
  if (isPdfKitSupportedImage(header)) {
    return BASE64_DATA_URL.test(src) ? src : blobToDataUrl(blob);
  }
  return rasterizeToPng(blob);
};

/**
 * Make every image of a pdfmake images dictionary embeddable by pdfkit.
 * Images that cannot be converted are left out and their keys returned,
 * so the export goes on without them instead of failing.
 */
export const ensurePdfKitSupportedImages = async (
  images: PdfMakeImages | undefined,
  convert: (src: string) => Promise<string> = toPdfKitImage,
): Promise<{ images: PdfMakeImages; skipped: Set<string> }> => {
  const skipped = new Set<string>();
  if (!images) return { images: {}, skipped };

  const entries = await Promise.all(
    Object.entries(images).map(async ([key, value]) => {
      if (typeof value !== 'string') return [key, value] as const;
      try {
        return [key, await convert(value)] as const;
      } catch (error) {
        console.warn(`[PDF] Image left out of the export: ${value.slice(0, 100)}`, error);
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
