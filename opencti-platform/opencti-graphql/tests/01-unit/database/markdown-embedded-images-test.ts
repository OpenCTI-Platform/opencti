import { describe, expect, it } from 'vitest';
import {
  encodeEmbeddedStoragePathForMarkdownUrl,
  collectDataUriImagesFromMarkdown,
  extractMarkdownImageReferences,
  findRemovedEmbeddedStoragePathsFromMarkdownFields,
  isEmbeddedStoragePathContained,
  parseDataUriImage,
  rewriteMarkdownImageUrls,
} from '../../../src/database/markdown-embedded-images';

describe('markdown-embedded-images utility', () => {
  it('should detect embedded markdown image links and extract their storage path', () => {
    const markdown = [
      'before',
      '![inline](embedded/Report/abc123/file.png)',
      '![other](https://example.org/embedded/Note/n-1/img.webp)',
      '![ignore](import/global/report.pdf)',
    ].join('\n');

    const refs = extractMarkdownImageReferences(markdown);

    expect(refs).toHaveLength(3);
    expect(refs[0].isEmbeddedStorage).toBe(true);
    expect(refs[0].embeddedStoragePath).toBe('embedded/Report/abc123/file.png');
    expect(refs[1].isEmbeddedStorage).toBe(true);
    expect(refs[1].embeddedStoragePath).toBe('embedded/Note/n-1/img.webp');
    expect(refs[2].isEmbeddedStorage).toBe(false);
  });

  it('should detect draft-prefixed embedded storage links', () => {
    const markdown = [
      '![draft-view](<draft/750a958d-816f-4b3e-b6ed-3fa8c9f42c7b/embedded/Report/31342e9b-520d-43ea-a015-75c16c05cbc7/coucou (2)-a90ce37e.png>)',
      '![draft-get](draft/750a958d-816f-4b3e-b6ed-3fa8c9f42c7b/embedded/Report/31342e9b-520d-43ea-a015-75c16c05cbc7b/coucou.png)',
    ].join('\n');

    const refs = extractMarkdownImageReferences(markdown);

    expect(refs).toHaveLength(2);
    expect(refs[0].isEmbeddedStorage).toBe(true);
    expect(refs[0].embeddedStoragePath).toBe('draft/750a958d-816f-4b3e-b6ed-3fa8c9f42c7b/embedded/Report/31342e9b-520d-43ea-a015-75c16c05cbc7/coucou (2)-a90ce37e.png');
    expect(refs[1].isEmbeddedStorage).toBe(true);
    expect(refs[1].embeddedStoragePath).toBe('draft/750a958d-816f-4b3e-b6ed-3fa8c9f42c7b/embedded/Report/31342e9b-520d-43ea-a015-75c16c05cbc7b/coucou.png');
  });

  it('should detect local embedded markdown links', () => {
    const markdown = '![local](embedded/upload_image_example.png)';

    const refs = extractMarkdownImageReferences(markdown);

    expect(refs).toHaveLength(1);
    expect(refs[0].isEmbeddedStorage).toBe(true);
    expect(refs[0].embeddedStoragePath).toBe('embedded/upload_image_example.png');
  });

  it('should decode percent-encoded embedded storage paths from markdown URLs', () => {
    const markdown = '![accent](embedded/Report/r-1/coucou%20%C3%A9%C3%A9%C3%A9.png)';

    const refs = extractMarkdownImageReferences(markdown);

    expect(refs).toHaveLength(1);
    expect(refs[0].isEmbeddedStorage).toBe(true);
    expect(refs[0].embeddedStoragePath).toBe('embedded/Report/r-1/coucou ééé.png');
  });

  it('should encode embedded storage paths for markdown URLs', () => {
    const encoded = encodeEmbeddedStoragePathForMarkdownUrl('embedded/Report/r-1/coucou ééé.png');

    expect(encoded).toBe('embedded/Report/r-1/coucou%20%C3%A9%C3%A9%C3%A9.png');
  });

  it('should rewrite only embedded storage image links', () => {
    const markdown = [
      '![one](embedded/Report/1/a.png)',
      '![two](https://example.org/no-change.png)',
    ].join('\n');

    const { markdown: rewritten, replacedCount } = rewriteMarkdownImageUrls(markdown, (ref) => {
      if (!ref.isEmbeddedStorage) {
        return undefined;
      }
      return 'data:image/png;base64,Zm9v';
    });

    expect(replacedCount).toBe(1);
    expect(rewritten).toContain('![one](data:image/png;base64,Zm9v)');
    expect(rewritten).toContain('![two](https://example.org/no-change.png)');
  });

  it('should parse and validate a valid image data URI', () => {
    const dataUri = `data:image/png;base64,${Buffer.from('png-bytes').toString('base64')}`;

    const parsed = parseDataUriImage(dataUri);

    expect(parsed.mimeType).toBe('image/png');
    expect(parsed.byteLength).toBe(Buffer.byteLength('png-bytes'));
    expect(parsed.dedupeKey).toHaveLength(64);
  });

  it('should read the file markings carried by a data URI image', () => {
    const payload = Buffer.from('img').toString('base64');
    const parsed = parseDataUriImage(`data:image/png;marking=m-1;marking=m%2F2;base64,${payload}`);

    expect(parsed.mimeType).toBe('image/png');
    expect(parsed.fileMarkings).toEqual(['m-1', 'm/2']);
    expect(parsed.bytes.toString()).toBe('img');
  });

  it('should return no file markings for a data URI image without marking parameter', () => {
    const parsed = parseDataUriImage(`data:image/png;base64,${Buffer.from('img').toString('base64')}`);

    expect(parsed.fileMarkings).toEqual([]);
  });

  it('should merge the file markings of the same image found several times', () => {
    const payload = Buffer.from('img').toString('base64');
    const markdown = `![a](data:image/png;marking=m-1;base64,${payload}) ![b](data:image/png;marking=m-2;base64,${payload})`;

    const collected = collectDataUriImagesFromMarkdown(markdown);

    expect(collected.images).toHaveLength(1);
    expect(collected.images[0].fileMarkings.sort()).toEqual(['m-1', 'm-2']);
    expect(collected.images[0].occurrences).toHaveLength(2);
  });

  it('should reject invalid data URI image format', () => {
    expect(() => parseDataUriImage('not-a-data-uri')).toThrowError('Invalid data URI image format');
  });

  it('should reject unsupported mime type', () => {
    const dataUri = `data:image/bmp;base64,${Buffer.from('bmp').toString('base64')}`;

    expect(() => parseDataUriImage(dataUri)).toThrowError('Unsupported data URI image mime type: image/bmp');
  });

  it('should reject svg mime type explicitly', () => {
    const dataUri = `data:image/svg+xml;base64,${Buffer.from('<svg/>').toString('base64')}`;

    expect(() => parseDataUriImage(dataUri)).toThrowError('Unsupported data URI image mime type: image/svg+xml');
  });

  it('should reject non-base64 image payload', () => {
    expect(() => parseDataUriImage('data:image/png,abcd')).toThrowError('Data URI image payload must be base64 encoded');
  });

  it('should enforce max per-image size', () => {
    const payload = Buffer.from('too-big').toString('base64');
    const dataUri = `data:image/png;base64,${payload}`;

    expect(() => parseDataUriImage(dataUri, { maxImageSizeBytes: 4 })).toThrowError('Data URI image exceeds max size (4 bytes)');
  });

  it('should dedupe duplicate data URI images in one markdown description', () => {
    const payload = Buffer.from('same-bytes').toString('base64');
    const dataUri = `data:image/png;base64,${payload}`;

    const markdown = [
      `![a](${dataUri})`,
      `![b](${dataUri})`,
    ].join('\n');

    const collected = collectDataUriImagesFromMarkdown(markdown);

    expect(collected.totalImagesDetected).toBe(2);
    expect(collected.images).toHaveLength(1);
    expect(collected.images[0].occurrences).toHaveLength(2);
  });

  it('should enforce max total markdown payload budget', () => {
    const one = `data:image/png;base64,${Buffer.from('12345').toString('base64')}`;
    const two = `data:image/png;base64,${Buffer.from('67890').toString('base64')}`;
    const markdown = `![a](${one})\n![b](${two})`;

    expect(() => collectDataUriImagesFromMarkdown(markdown, { maxTotalSizeBytes: 8 }))
      .toThrowError('Data URI images exceed max total size (8 bytes)');
  });

  it('should compute removed embedded storage paths from markdown field updates', () => {
    const previousPayload = {
      description: [
        '![keep](embedded/Report/r-1/keep.png)',
        '![remove](embedded/Report/r-1/remove.png)',
      ].join('\n'),
      content: '![other](embedded/Report/r-2/nope.png)',
    };
    const nextPayload = {
      description: '![keep](embedded/Report/r-1/keep.png)',
      content: 'No markdown image anymore',
    };

    const removed = findRemovedEmbeddedStoragePathsFromMarkdownFields(previousPayload, nextPayload, {
      entityType: 'Report',
      entityId: 'r-1',
    });

    expect(removed).toEqual(['embedded/Report/r-1/remove.png']);
  });

  it('should resolve local embedded links with entity context for removed-path detection', () => {
    const previousPayload = {
      description: [
        '![keep](embedded/keep.png)',
        '![remove](embedded/remove.png)',
      ].join('\n'),
    };
    const nextPayload = {
      description: '![keep](embedded/keep.png)',
    };

    const removed = findRemovedEmbeddedStoragePathsFromMarkdownFields(previousPayload, nextPayload, {
      entityType: 'Report',
      entityId: 'r-1',
    });

    expect(removed).toEqual(['embedded/Report/r-1/remove.png']);
  });
});

describe('isEmbeddedStoragePathContained', () => {
  const options = { entityType: 'Report', entityId: 'r1' };

  it('should accept a path under the entity prefix', () => {
    expect(isEmbeddedStoragePathContained('embedded/Report/r1/a.png', options)).toBe(true);
  });

  it('should reject a path under another entity id', () => {
    expect(isEmbeddedStoragePathContained('embedded/Report/r2/a.png', options)).toBe(false);
  });

  it('should reject a path under another entity type', () => {
    expect(isEmbeddedStoragePathContained('embedded/Malware/r1/a.png', options)).toBe(false);
  });

  it('should reject a path containing parent directory segments', () => {
    expect(isEmbeddedStoragePathContained('embedded/Report/r1/../r2/a.png', options)).toBe(false);
  });

  it('should accept a file name containing consecutive dots', () => {
    expect(isEmbeddedStoragePathContained('embedded/Report/r1/shot..v2.png', options)).toBe(true);
  });

  it('should reject a path with a parent segment using a backslash separator', () => {
    expect(isEmbeddedStoragePathContained('embedded/Report/r1/..\\r2/a.png', options)).toBe(false);
  });

  it('should accept any embedded path when no entity context is given', () => {
    expect(isEmbeddedStoragePathContained('embedded/Report/r1/a.png', {})).toBe(true);
  });
});
