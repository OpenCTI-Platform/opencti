import { describe, expect, it, vi } from 'vitest';
import { ensurePdfKitSupportedImages, isPdfKitSupportedImage, removeImageNodes } from './pdfImages';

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

  describe('ensurePdfKitSupportedImages', () => {
    it('returns an empty dictionary when there are no images', async () => {
      const result = await ensurePdfKitSupportedImages(undefined);
      expect(result.images).toEqual({});
      expect(result.skipped.size).toBe(0);
    });

    it('converts every image and leaves out the ones that cannot be converted', async () => {
      vi.spyOn(console, 'warn').mockImplementation(() => {});
      const convert = vi.fn(async (src: string) => {
        if (src.includes('broken')) throw new Error('Unknown image format');
        return `data:image/png;base64,${src}`;
      });

      const result = await ensurePdfKitSupportedImages(
        { ok: 'ok.webp', ko: 'https://example.com/broken.webp', def: { url: 'https://example.com/a.png' } },
        convert,
      );

      expect(result.images).toEqual({
        ok: 'data:image/png;base64,ok.webp',
        def: { url: 'https://example.com/a.png' },
      });
      expect([...result.skipped]).toEqual(['ko']);
      expect(convert).toHaveBeenCalledTimes(2);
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

    it('returns the content untouched when nothing was skipped', () => {
      const content = [{ image: 'ok' }];
      expect(removeImageNodes(content, new Set())).toBe(content);
    });
  });
});
