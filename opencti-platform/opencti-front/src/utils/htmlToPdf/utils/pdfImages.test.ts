import { deflateSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ensurePdfKitSupportedImages, isPdfKitDecodableImage, isPdfKitSupportedImage, removeImageNodes, toPdfKitImage } from './pdfImages';

const ascii = (text: string) => [...text].map((char) => char.charCodeAt(0));
const pngChunk = (type: string, data: number[]) => [
  (data.length >>> 24) & 0xFF, (data.length >>> 16) & 0xFF, (data.length >>> 8) & 0xFF, data.length & 0xFF,
  ...ascii(type), ...data, 0, 0, 0, 0, // CRCs are not checked
];
// zlib stream of one 1x1 RGBA red pixel (filter byte + 4 bytes).
const VALID_IDAT = [0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF];
// IHDR of a 1x1, 8-bit RGBA, non-interlaced image unless told otherwise.
const ihdr = ({ width = 1, height = 1, bitDepth = 8, colorType = 6, interlace = 0 } = {}) => [
  0, 0, 0, width, 0, 0, 0, height, bitDepth, colorType, 0, 0, interlace,
];
const buildPng = (idat: number[], header = ihdr()) => new Uint8Array([
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
  ...pngChunk('IHDR', header),
  ...pngChunk('IDAT', idat),
  ...pngChunk('IEND', []),
]);
const MINIMAL_PNG = buildPng(VALID_IDAT);
const SOI = [0xFF, 0xD8];
const EOI = [0xFF, 0xD9];
// SOF0 frame header: length 11, precision 8, given height and width, channels, one component spec.
const sof0 = (height: number, width: number, channels: number) => [
  0xFF, 0xC0, 0x00, 0x0B, 0x08, height >> 8, height & 0xFF, width >> 8, width & 0xFF, channels, 1, 0x11, 0,
];
// An APP0 segment whose payload holds the given bytes.
const app0 = (payload: number[]) => [0xFF, 0xE0, 0x00, payload.length + 2, ...payload];
const MINIMAL_JPEG = new Uint8Array([...SOI, ...sof0(1, 1, 1), ...EOI]);

describe('pdfImages', () => {
  describe('isPdfKitSupportedImage', () => {
    it('accepts PNG and JPEG signatures', () => {
      expect(isPdfKitSupportedImage(new Uint8Array([0x89, 0x50, 0x4E, 0x47]))).toBe(true);
      expect(isPdfKitSupportedImage(new Uint8Array([0xFF, 0xD8, 0xFF, 0xE0]))).toBe(true);
    });

    it('rejects other formats', () => {
      // RIFF (WebP), GIF8, '<svg', '<!DO' (an HTML page)
      expect(isPdfKitSupportedImage(new Uint8Array([0x52, 0x49, 0x46, 0x46]))).toBe(false);
      expect(isPdfKitSupportedImage(new Uint8Array([0x47, 0x49, 0x46, 0x38]))).toBe(false);
      expect(isPdfKitSupportedImage(new Uint8Array([0x3C, 0x73, 0x76, 0x67]))).toBe(false);
      expect(isPdfKitSupportedImage(new Uint8Array([0x3C, 0x21, 0x44, 0x4F]))).toBe(false);
      expect(isPdfKitSupportedImage(new Uint8Array([]))).toBe(false);
    });
  });

  describe('isPdfKitDecodableImage', () => {
    it('accepts complete PNG and JPEG files', async () => {
      expect(await isPdfKitDecodableImage(MINIMAL_PNG)).toBe(true);
      expect(await isPdfKitDecodableImage(MINIMAL_JPEG)).toBe(true);
    });

    it('rejects truncated PNG and JPEG files', async () => {
      expect(await isPdfKitDecodableImage(MINIMAL_PNG.slice(0, 4))).toBe(false);
      expect(await isPdfKitDecodableImage(MINIMAL_PNG.slice(0, MINIMAL_PNG.length - 12))).toBe(false);
      expect(await isPdfKitDecodableImage(MINIMAL_JPEG.slice(0, MINIMAL_JPEG.length - 2))).toBe(false);
      expect(await isPdfKitDecodableImage(new Uint8Array([0xFF, 0xD8, 0xFF, 0xD9]))).toBe(false);
    });

    it('walks the JPEG segments to the frame header', async () => {
      expect(await isPdfKitDecodableImage(new Uint8Array([...SOI, ...app0([0x4A, 0x46, 0x49, 0x46, 0]), ...sof0(2, 3, 3), ...EOI]))).toBe(true);
      // Frame header bytes inside a segment payload are not a frame header.
      expect(await isPdfKitDecodableImage(new Uint8Array([...SOI, ...app0(sof0(1, 1, 1)), ...EOI]))).toBe(false);
    });

    it('rejects a JPEG frame header pdfkit cannot use', async () => {
      expect(await isPdfKitDecodableImage(new Uint8Array([...SOI, ...sof0(0, 1, 1), ...EOI]))).toBe(false);
      expect(await isPdfKitDecodableImage(new Uint8Array([...SOI, ...sof0(1, 0, 1), ...EOI]))).toBe(false);
      expect(await isPdfKitDecodableImage(new Uint8Array([...SOI, ...sof0(1, 1, 2), ...EOI]))).toBe(false);
      expect(await isPdfKitDecodableImage(new Uint8Array([...SOI, ...sof0(1, 1, 1).slice(0, 8)]))).toBe(false);
    });

    it('rejects a PNG whose pixel data does not inflate', async () => {
      // Well-formed chunks, but the IDAT data is zeroed.
      expect(await isPdfKitDecodableImage(buildPng(VALID_IDAT.map(() => 0)))).toBe(false);
      // Truncated zlib stream.
      expect(await isPdfKitDecodableImage(buildPng(VALID_IDAT.slice(0, 6)))).toBe(false);
    });

    it('rejects a PNG whose scanlines use an unknown filter type or are missing', async () => {
      expect(await isPdfKitDecodableImage(buildPng([...deflateSync(Buffer.from([4, 255, 0, 0, 255]))]))).toBe(true);
      expect(await isPdfKitDecodableImage(buildPng([...deflateSync(Buffer.from([5, 255, 0, 0, 255]))]))).toBe(false);
      expect(await isPdfKitDecodableImage(buildPng([...deflateSync(Buffer.from([0, 255, 0]))]))).toBe(false);
    });

    it('follows the Adam7 passes of an interlaced PNG', async () => {
      const header = ihdr({ width: 2, height: 2, colorType: 2, interlace: 1 });
      // 2x2 RGB interlaced: pass 1 (1 pixel), pass 6 (1 pixel), pass 7 (2 pixels), each row with its filter byte.
      const interlaced = [0, 1, 2, 3, 0, 4, 5, 6, 0, 1, 2, 3, 4, 5, 6];
      expect(await isPdfKitDecodableImage(buildPng([...deflateSync(Buffer.from(interlaced))], header))).toBe(true);
      // The same image laid out without interlacing is one byte short of the passes.
      const progressive = [0, 1, 2, 3, 4, 5, 6, 0, 1, 2, 3, 4, 5, 6];
      expect(await isPdfKitDecodableImage(buildPng([...deflateSync(Buffer.from(progressive))], header))).toBe(false);
      // A filter type out of range at the start of pass 7.
      const badPass = [0, 1, 2, 3, 0, 4, 5, 6, 9, 1, 2, 3, 4, 5, 6];
      expect(await isPdfKitDecodableImage(buildPng([...deflateSync(Buffer.from(badPass))], header))).toBe(false);
    });

    it('rejects a PNG header with an invalid color type or bit depth', async () => {
      expect(await isPdfKitDecodableImage(buildPng(VALID_IDAT, ihdr({ colorType: 5 })))).toBe(false);
      expect(await isPdfKitDecodableImage(buildPng(VALID_IDAT, ihdr({ bitDepth: 4 })))).toBe(false);
      expect(await isPdfKitDecodableImage(buildPng(VALID_IDAT, ihdr({ width: 0 })))).toBe(false);
    });

    it('rejects a PNG without pixel data or with a chunk past the end of the file', async () => {
      expect(await isPdfKitDecodableImage(buildPng([]).filter((_, i) => i < 33 || i >= 45))).toBe(false);
      const overflowing = buildPng(VALID_IDAT);
      overflowing[36] = 0xFF; // IDAT length byte
      expect(await isPdfKitDecodableImage(overflowing)).toBe(false);
    });
  });

  describe('ensurePdfKitSupportedImages', () => {
    it('returns an empty dictionary when there are no images', async () => {
      const result = await ensurePdfKitSupportedImages(undefined);
      expect(result.images).toEqual({});
      expect(result.skipped.size).toBe(0);
    });

    it('converts every image and leaves out the ones that cannot be converted', async () => {
      vi.spyOn(console, 'warn').mockImplementation(() => {});
      const convert = vi.fn(async (src: string | { url: string }) => {
        const url = typeof src === 'string' ? src : src.url;
        if (url.includes('broken')) throw new Error('Unknown image format');
        return `data:image/png;base64,${url}`;
      });

      const result = await ensurePdfKitSupportedImages(
        {
          ok: 'ok.webp',
          ko: 'https://example.com/broken.webp',
          def: { url: 'https://example.com/a.webp', headers: { Authorization: 'x' } },
          defKo: { url: 'https://example.com/broken.gif' },
        },
        convert,
      );

      expect(result.images).toEqual({
        ok: 'data:image/png;base64,ok.webp',
        def: 'data:image/png;base64,https://example.com/a.webp',
      });
      expect([...result.skipped].sort()).toEqual(['defKo', 'ko']);
      expect(convert).toHaveBeenCalledWith({ url: 'https://example.com/a.webp', headers: { Authorization: 'x' } });
      expect(convert).toHaveBeenCalledTimes(4);
    });
  });

  describe('toPdfKitImage', () => {
    const WEBP_BYTES = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00]);
    let decodable = true;
    let canvasDataUrl = 'data:image/png;base64,converted';

    class FakeImage {
      onload: (() => void) | null = null;

      onerror: (() => void) | null = null;

      naturalWidth = 10;

      naturalHeight = 10;

      width = 10;

      height = 10;

      set src(_value: string) {
        setTimeout(() => (decodable ? this.onload?.() : this.onerror?.()), 0);
      }
    }

    const mockFetch = (bytes: Uint8Array, ok = true) => {
      const fetchMock = vi.fn(async () => ({
        ok,
        status: ok ? 200 : 404,
        blob: async () => new Blob([bytes as BlobPart]),
      }));
      vi.stubGlobal('fetch', fetchMock);
      return fetchMock;
    };

    beforeEach(() => {
      decodable = true;
      canvasDataUrl = 'data:image/png;base64,converted';
      vi.stubGlobal('Image', FakeImage);
      URL.createObjectURL = vi.fn(() => 'blob:fake');
      URL.revokeObjectURL = vi.fn();
      vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ drawImage: vi.fn() } as unknown as CanvasRenderingContext2D);
      vi.spyOn(HTMLCanvasElement.prototype, 'toDataURL').mockImplementation(() => canvasDataUrl);
    });

    afterEach(() => {
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
    });

    it('keeps a base64 PNG data URL as it is', async () => {
      mockFetch(MINIMAL_PNG);
      const src = 'data:image/png;base64,iVBORw0KGgo=';
      expect(await toPdfKitImage(src)).toBe(src);
    });

    it('converts a WebP image to PNG', async () => {
      mockFetch(WEBP_BYTES);
      expect(await toPdfKitImage('https://example.com/a.webp')).toBe('data:image/png;base64,converted');
    });

    it('fetches an image definition with its headers', async () => {
      const fetchMock = mockFetch(WEBP_BYTES);
      await toPdfKitImage({ url: 'https://example.com/a.webp', headers: { Authorization: 'x' } });
      expect(fetchMock).toHaveBeenCalledWith('https://example.com/a.webp', { headers: { Authorization: 'x' } });
    });

    it('re-encodes a PNG the check rejects when the browser decodes it', async () => {
      // Valid zlib stream followed by zero padding: DecompressionStream rejects it, browsers decode it.
      mockFetch(buildPng([...VALID_IDAT, 0, 0, 0, 0]));
      expect(await toPdfKitImage('https://example.com/padded.png')).toBe('data:image/png;base64,converted');
    });

    it('rejects a truncated PNG the browser cannot decode either', async () => {
      mockFetch(MINIMAL_PNG.slice(0, 4));
      decodable = false;
      await expect(toPdfKitImage('data:image/png;base64,iVBORw==')).rejects.toThrow('cannot be decoded');
    });

    it('rejects an image the browser cannot decode', async () => {
      mockFetch(WEBP_BYTES);
      decodable = false;
      await expect(toPdfKitImage('https://example.com/broken.webp')).rejects.toThrow('cannot be decoded');
    });

    it('rejects an image the canvas cannot encode', async () => {
      mockFetch(WEBP_BYTES);
      canvasDataUrl = 'data:,';
      await expect(toPdfKitImage('https://example.com/huge.webp')).rejects.toThrow('cannot be converted');
    });

    it('rejects an image that cannot be fetched', async () => {
      mockFetch(MINIMAL_PNG, false);
      await expect(toPdfKitImage('https://example.com/missing.png')).rejects.toThrow('Cannot fetch image (404)');
    });
  });

  describe('removeImageNodes', () => {
    it('replaces nested image nodes referencing a skipped key', () => {
      const content = [
        { text: 'title' },
        { image: 'ko', width: 200 },
        { stack: [{ image: 'ok' }, { columns: [{ image: 'ko' }] }] },
        { table: { body: [[{ image: 'ko' }, 'cell']] } },
      ];

      expect(removeImageNodes(content, new Set(['ko']))).toEqual([
        { text: 'title' },
        { text: '' },
        { stack: [{ image: 'ok' }, { columns: [{ text: '' }] }] },
        { table: { body: [[{ text: '' }, 'cell']] } },
      ]);
    });

    it('keeps the page break and style of a removed image node', () => {
      const content = [{ image: 'ko', width: 200, style: ['html-img', 'pdf-pagebreak-before'], pageBreak: 'before' }];
      expect(removeImageNodes(content, new Set(['ko']))).toEqual([
        { text: '', style: ['html-img', 'pdf-pagebreak-before'], pageBreak: 'before' },
      ]);
    });

    it('returns the content untouched when nothing was skipped', () => {
      const content = [{ image: 'ok' }];
      expect(removeImageNodes(content, new Set())).toBe(content);
    });
  });
});
