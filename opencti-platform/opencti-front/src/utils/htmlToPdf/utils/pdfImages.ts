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

const readUint32 = (bytes: Uint8Array, offset: number) => (
  ((bytes[offset] << 24) >>> 0) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3]
);

const readChunkType = (bytes: Uint8Array, offset: number) => String.fromCharCode(...bytes.subarray(offset, offset + 4));

type PngHeader = { width: number; height: number; bitDepth: number; colorType: number; interlace: number };

/**
 * Walk the PNG chunks: IHDR first, chunk lengths within the file, an IEND chunk.
 * Returns the header and the concatenated IDAT (compressed pixel) data, or null when the file is malformed.
 */
export const extractPngImageData = (bytes: Uint8Array): { header: PngHeader; data: Uint8Array<ArrayBuffer> } | null => {
  const parts: Uint8Array[] = [];
  let header: PngHeader | null = null;
  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const length = readUint32(bytes, offset);
    const type = readChunkType(bytes, offset + 4);
    const next = offset + 12 + length;
    if (next > bytes.length) return null;
    if (offset === 8) {
      if (type !== 'IHDR' || length < 13) return null;
      header = {
        width: readUint32(bytes, offset + 8),
        height: readUint32(bytes, offset + 12),
        bitDepth: bytes[offset + 16],
        colorType: bytes[offset + 17],
        interlace: bytes[offset + 20],
      };
    }
    if (type === 'IDAT') parts.push(bytes.subarray(offset + 8, offset + 8 + length));
    if (type === 'IEND') {
      if (!header || parts.length === 0) return null;
      const data = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
      parts.reduce((position, part) => {
        data.set(part, position);
        return position + part.length;
      }, 0);
      return { header, data };
    }
    offset = next;
  }
  return null;
};

// Channels per color type, with the bit depths the PNG specification allows for it.
const PNG_COLOR_TYPES: Record<number, { channels: number; bitDepths: number[] }> = {
  0: { channels: 1, bitDepths: [1, 2, 4, 8, 16] }, // gray
  2: { channels: 3, bitDepths: [8, 16] }, // RGB
  3: { channels: 1, bitDepths: [1, 2, 4, 8] }, // palette
  4: { channels: 2, bitDepths: [8, 16] }, // gray + alpha
  6: { channels: 4, bitDepths: [8, 16] }, // RGB + alpha
};

// Adam7 passes: x start, y start, x step, y step.
const ADAM7_PASSES = [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]];

/**
 * The scanlines of the inflated pixel data, as [row count, row length] pairs:
 * one pair for the whole image, or one per Adam7 pass when interlaced.
 * Each row is a filter byte followed by the row's pixels. Null when the header is invalid.
 */
export const pngScanlines = ({ width, height, bitDepth, colorType, interlace }: PngHeader): Array<[number, number]> | null => {
  const color = PNG_COLOR_TYPES[colorType];
  if (!color || !color.bitDepths.includes(bitDepth) || width === 0 || height === 0 || interlace > 1) return null;
  const rowLength = (pixels: number) => 1 + Math.ceil((pixels * color.channels * bitDepth) / 8);
  if (interlace === 0) return [[height, rowLength(width)]];
  return ADAM7_PASSES.flatMap(([xStart, yStart, xStep, yStep]): Array<[number, number]> => {
    const passWidth = width > xStart ? Math.ceil((width - xStart) / xStep) : 0;
    const passHeight = height > yStart ? Math.ceil((height - yStart) / yStep) : 0;
    return passWidth && passHeight ? [[passHeight, rowLength(passWidth)]] : [];
  });
};

/**
 * Follow the scanlines through the inflated data as it streams in: every row must
 * start with a known filter type (0 to 4), and the data must hold every row.
 */
const createScanlineChecker = (scanlines: Array<[number, number]>) => {
  let pass = 0;
  let rowsLeft = scanlines[0][0];
  let toRowEnd = 0;
  const nextPass = () => {
    while (rowsLeft === 0 && pass < scanlines.length - 1) {
      pass += 1;
      [rowsLeft] = scanlines[pass];
    }
  };
  return {
    push: (chunk: Uint8Array) => {
      let position = 0;
      while (position < chunk.length) {
        if (toRowEnd === 0) {
          nextPass();
          if (rowsLeft === 0) return true; // every row is there: ignore what follows
          if (chunk[position] > 4) return false;
          rowsLeft -= 1;
          [, toRowEnd] = scanlines[pass];
        }
        const taken = Math.min(toRowEnd, chunk.length - position);
        position += taken;
        toRowEnd -= taken;
      }
      return true;
    },
    isComplete: () => {
      nextPass();
      return rowsLeft === 0 && toRowEnd === 0;
    },
  };
};

// pdfkit decodes the pixel data of PNGs with transparency or interlacing: check it inflates
// into complete scanlines with valid filter types.
const hasReadablePixelData = async (header: PngHeader, data: Uint8Array<ArrayBuffer>) => {
  const scanlines = pngScanlines(header);
  if (!scanlines) return false;
  if (typeof DecompressionStream === 'undefined') return true;
  const checker = createScanlineChecker(scanlines);
  try {
    const reader = new ReadableStream<BufferSource>({
      start(controller) {
        controller.enqueue(data);
        controller.close();
      },
    }).pipeThrough(new DecompressionStream('deflate')).getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return checker.isComplete();
      if (!checker.push(value)) {
        await reader.cancel();
        return false;
      }
    }
  } catch {
    return false;
  }
};

// The frame header (SOFn) markers pdfkit looks for: FFC0-FFCF except DHT (C4).
const isJpegFrameMarker = (marker: number) => marker >= 0xC0 && marker <= 0xCF && marker !== 0xC4;

const JPEG_CHANNELS = [1, 3, 4]; // gray, RGB, CMYK: the color spaces pdfkit maps

const readUint16 = (bytes: Uint8Array, offset: number) => (bytes[offset] << 8) + bytes[offset + 1];

/**
 * Walk the JPEG segments from SOI the way pdfkit does until the frame header,
 * then check the size and channel count pdfkit reads from it, and the end-of-image marker.
 */
const isReadableJpeg = (bytes: Uint8Array) => {
  let offset = 2;
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xFF) return false;
    const marker = bytes[offset + 1];
    const length = readUint16(bytes, offset + 2);
    if (isJpegFrameMarker(marker)) {
      // length (2), precision (1), height (2), width (2), channels (1)
      if (length < 8 || offset + 2 + length > bytes.length) return false;
      const height = readUint16(bytes, offset + 5);
      const width = readUint16(bytes, offset + 7);
      const channels = bytes[offset + 9];
      const hasEnd = bytes[bytes.length - 2] === 0xFF && bytes[bytes.length - 1] === 0xD9;
      return height > 0 && width > 0 && JPEG_CHANNELS.includes(channels) && hasEnd;
    }
    if (length < 2) return false;
    offset += 2 + length;
  }
  return false;
};

/**
 * Check what pdfkit reads, so a truncated or corrupt PNG or JPEG is not handed to it:
 * a PNG needs well-formed chunks from IHDR to IEND and pixel data that inflates into
 * complete scanlines with valid filter types,
 * a JPEG segments leading to a usable frame header, and its end-of-image marker.
 */
export const isPdfKitDecodableImage = async (bytes: Uint8Array) => {
  if (!isPdfKitSupportedImage(bytes)) return false;
  if (bytes[0] === 0x89) {
    const png = extractPngImageData(bytes);
    return png !== null && hasReadablePixelData(png.header, png.data);
  }
  return isReadableJpeg(bytes);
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
  if (isPdfKitSupportedImage(bytes) && await isPdfKitDecodableImage(bytes)) {
    return BASE64_DATA_URL.test(url) ? url : blobToDataUrl(blob);
  }
  // Other formats, and PNG or JPEG files the check rejects (it is stricter than pdfkit on
  // some files, such as padding after the zlib stream): let the browser re-encode them as PNG.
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
        // Keep what places the node in the flow, such as a page break before it.
        const { style, pageBreak, pageOrientation } = record;
        return Object.fromEntries(Object.entries({ text: '', style, pageBreak, pageOrientation })
          .filter(([, value]) => value !== undefined));
      }
      return Object.fromEntries(Object.entries(record).map(([k, v]) => [k, walk(v)]));
    }
    return node;
  };
  return walk(content) as T;
};
