import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  collectTempImageTokensFromDescriptionFields,
  resolveEmbeddedImagesInDescriptionFieldsForExport,
  rewriteEmbeddedDataUriImagesInDescriptions,
  rewriteEmbeddedDataUriImagesInUpdateInputs,
  rewriteMarkdownPatchUpdatesForExport,
  rewriteTempImageTokensInDescriptions,
} from '../../../src/database/middlewareEmbeddedImages';
import { loadFile, uploadToStorage } from '../../../src/database/file-storage';
import { getFileContent } from '../../../src/database/raw-file-storage';
import { wait } from '../../../src/database/utils';
import { FunctionalError } from '../../../src/config/errors';

vi.mock('../../../src/database/file-storage', () => ({
  uploadToStorage: vi.fn(),
  loadFile: vi.fn(),
}));

vi.mock('../../../src/database/raw-file-storage', () => ({
  getFileContent: vi.fn(),
}));

vi.mock('../../../src/database/utils', async () => {
  const actual = await vi.importActual('../../../src/database/utils');
  return {
    ...actual,
    wait: vi.fn(),
  };
});

describe('middlewareEmbeddedImages temp-token helpers', () => {
  it('should collect temp image UUID tokens in markdown order across nested description fields', () => {
    const payload = {
      description: [
        '![a](opencti-image://temp/11111111-1111-1111-1111-111111111111)',
        '![b](/storage/temp/22222222-2222-2222-2222-222222222222)',
      ].join('\n'),
      nested: {
        content: '![c](https://platform.local/temp/33333333-3333-3333-3333-333333333333)',
      },
    };

    const tokens = collectTempImageTokensFromDescriptionFields(payload);

    expect(tokens).toEqual([
      '11111111-1111-1111-1111-111111111111',
      '22222222-2222-2222-2222-222222222222',
      '33333333-3333-3333-3333-333333333333',
    ]);
  });

  it('should rewrite only mapped temp image tokens and keep other markdown image links unchanged', () => {
    const payload: Record<string, unknown> = {
      description: [
        '![mapped](opencti-image://temp/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa)',
        '![unmapped](opencti-image://temp/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb)',
        '![regular](https://example.org/static.png)',
      ].join('\n'),
      nested: {
        x_opencti_description: '![mapped2](/storage/temp/cccccccc-cccc-cccc-cccc-cccccccccccc)',
      },
    };

    const tokenToUrl = new Map<string, string>([
      ['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '/storage/view/embedded/Report/r-1/a.png'],
      ['cccccccc-cccc-cccc-cccc-cccccccccccc', '/storage/view/embedded/Report/r-1/c.png'],
    ]);

    rewriteTempImageTokensInDescriptions(payload, tokenToUrl);

    expect(payload.description).toContain('![mapped](/storage/view/embedded/Report/r-1/a.png)');
    expect(payload.description).toContain('![unmapped](opencti-image://temp/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb)');
    expect(payload.description).toContain('![regular](https://example.org/static.png)');

    expect((payload.nested as Record<string, unknown>).x_opencti_description)
      .toContain('![mapped2](/storage/view/embedded/Report/r-1/c.png)');
  });
});

describe('middlewareEmbeddedImages markdown rewrite helpers', () => {
  const user = { id: 'user-1' } as any;
  const userContext = { user } as any;

  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(loadFile).mockImplementation((async (_ctx: unknown, _user: unknown, path: string) => ({ id: path })) as any);
  });

  it('should rewrite data URI images in description fields for create-like payloads', async () => {
    vi.mocked(uploadToStorage).mockResolvedValue({
      upload: { name: 'Report/r-1/image-a.png' },
    } as any);

    const payload: Record<string, unknown> = {
      description: `![coucou ééé 223.png](data:image/png;base64,${Buffer.from('img-a').toString('base64')})`,
    };

    await rewriteEmbeddedDataUriImagesInDescriptions(
      {} as any,
      {} as any,
      payload,
      {
        entityType: 'Report',
        entityId: 'r-1',
        entity: { internal_id: 'r-1', entity_type: 'Report' } as any,
        fileMarkings: [],
      },
    );

    expect(payload.description).toContain('![coucou ééé 223.png](embedded/Report/r-1/image-a.png)');
    expect(uploadToStorage).toHaveBeenCalledTimes(1);
    expect(vi.mocked(uploadToStorage).mock.calls[0][3]).toMatchObject({
      filename: 'coucou-eee-223.png',
      mimeType: 'image/png',
    });
  });

  it('should keep the markings of the inlined image in addition to the markings of the entity', async () => {
    vi.mocked(uploadToStorage).mockResolvedValue({
      upload: { name: 'Report/r-1/image-a.png' },
    } as any);
    const payload: Record<string, unknown> = {
      description: `![a](data:image/png;marking=file-m;marking=shared-m;base64,${Buffer.from('img-a').toString('base64')})`,
    };

    await rewriteEmbeddedDataUriImagesInDescriptions(
      {} as any,
      {} as any,
      payload,
      {
        entityType: 'Report',
        entityId: 'r-1',
        entity: { internal_id: 'r-1', entity_type: 'Report' } as any,
        fileMarkings: ['entity-m', 'shared-m'],
      },
    );

    expect(payload.description).toBe('![a](embedded/Report/r-1/image-a.png)');
    const uploadOptions = vi.mocked(uploadToStorage).mock.calls[0][4] as { file_markings: string[] };
    expect([...uploadOptions.file_markings].sort()).toEqual(['entity-m', 'file-m', 'shared-m']);
  });

  it('should store an inlined image of the same content once with the markings of every occurrence', async () => {
    vi.mocked(uploadToStorage).mockResolvedValue({
      upload: { name: 'Report/r-1/image-a.png' },
    } as any);
    const base64 = Buffer.from('img-a').toString('base64');
    const payload: Record<string, unknown> = {
      description: `![a](data:image/png;marking=m-1;base64,${base64}) ![b](data:image/png;base64,${base64})`,
    };

    await rewriteEmbeddedDataUriImagesInDescriptions(
      {} as any,
      {} as any,
      payload,
      {
        entityType: 'Report',
        entityId: 'r-1',
        entity: { internal_id: 'r-1', entity_type: 'Report' } as any,
        fileMarkings: [],
      },
    );

    expect(payload.description).toBe('![a](embedded/Report/r-1/image-a.png) ![b](embedded/Report/r-1/image-a.png)');
    expect(uploadToStorage).toHaveBeenCalledTimes(1);
    expect((vi.mocked(uploadToStorage).mock.calls[0][4] as { file_markings: string[] }).file_markings).toEqual(['m-1']);
  });

  it('should carry the markings of the file in the data URI of an inlined image on export', async () => {
    vi.mocked(loadFile).mockResolvedValue({ id: 'embedded/Report/r1/own.png', metaData: { file_markings: ['file-m', 'other/m'] } } as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      { description: '![x](embedded/Report/r1/own.png)' },
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe('![x](data:image/png;marking=file-m;marking=other%2Fm;base64,Zm9v)');
  });

  it('should rewrite embedded markdown URL with encoded filename when uploaded name contains spaces and accents', async () => {
    vi.mocked(uploadToStorage).mockResolvedValue({
      upload: { name: 'Report/r-1/coucou ééé.png' },
    } as any);

    const payload: Record<string, unknown> = {
      description: `![accent](data:image/png;base64,${Buffer.from('img-encoded').toString('base64')})`,
    };

    await rewriteEmbeddedDataUriImagesInDescriptions(
      {} as any,
      {} as any,
      payload,
      {
        entityType: 'Report',
        entityId: 'r-1',
        entity: { internal_id: 'r-1', entity_type: 'Report' } as any,
        fileMarkings: [],
      },
    );

    expect(payload.description).toContain('![accent](embedded/Report/r-1/coucou%20%C3%A9%C3%A9%C3%A9.png)');
  });

  it('should rewrite data URI images in update inputs for upsert/update-like patches', async () => {
    vi.mocked(uploadToStorage).mockResolvedValue({
      upload: { name: 'Report/r-2/image-b.png' },
    } as any);

    const updates = [
      {
        key: 'description',
        value: [`![b](data:image/png;base64,${Buffer.from('img-b').toString('base64')})`],
        operation: 'replace',
      },
      {
        key: 'name',
        value: ['untouched'],
        operation: 'replace',
      },
    ] as any[];

    await rewriteEmbeddedDataUriImagesInUpdateInputs(
      {} as any,
      {} as any,
      updates as any,
      {
        entityType: 'Report',
        entityId: 'r-2',
        entity: { internal_id: 'r-2', entity_type: 'Report' } as any,
        fileMarkings: [],
      },
    );

    expect(updates[0].value[0]).toContain('![b](embedded/Report/r-2/image-b.png)');
    expect(updates[1].value[0]).toBe('untouched');
  });

  it('should resolve embedded markdown image URLs to data URIs for export without mutating input', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = {
      description: '![x](embedded/Report/r-3/image-c.png)',
      name: 'Report name',
    };

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r-3' },
    );

    expect(rewritten.description).toContain('data:image/png;base64,Zm9v');
    expect(payload.description).toBe('![x](embedded/Report/r-3/image-c.png)');
    expect(rewritten.name).toBe('Report name');
  });

  it('should rewrite markdown patch updates for export and keep non-string values untouched', async () => {
    vi.mocked(getFileContent).mockResolvedValue('YmFy' as any);

    const updates = [
      {
        key: 'description',
        value: ['![x](embedded/Report/r-4/image-d.png)', { keep: true }],
        operation: 'replace',
      },
      {
        key: 'name',
        value: ['not-markdown-field'],
        operation: 'replace',
      },
    ] as any[];

    const rewritten = await rewriteMarkdownPatchUpdatesForExport(
      userContext,
      user,
      updates as any,
      { entityType: 'Report', entityId: 'r-4' },
    );

    expect(rewritten[0].value[0]).toContain('data:image/png;base64,YmFy');
    expect(rewritten[0].value[1]).toEqual({ keep: true });
    expect(rewritten[1].value[0]).toBe('not-markdown-field');
  });

  it('should keep the original URI and skip the file read for a path outside the entity prefix on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = {
      description: '![x](embedded/Report/other-id/other.png)',
    };

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should keep the original URI and skip the file read for a path with parent segments on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = {
      description: '![x](embedded/Report/r1/../other-id/other.png)',
    };

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should still inline a path inside the entity prefix on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      { description: '![x](embedded/Report/r1/own.png)' },
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toContain('data:image/png;base64,Zm9v');
    expect(getFileContent).toHaveBeenCalledTimes(1);
  });

  it('should keep the original URI and skip the file read for a path outside the entity prefix in patch updates', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const updates = [
      {
        key: 'description',
        value: ['![x](embedded/Report/other-id/other.png)'],
        operation: 'replace',
      },
    ] as any[];

    const rewritten = await rewriteMarkdownPatchUpdatesForExport(
      userContext,
      user,
      updates as any,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten[0].value[0]).toBe('![x](embedded/Report/other-id/other.png)');
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should check read access on the entity file path before reading its content', async () => {
    vi.mocked(loadFile).mockResolvedValue({ id: 'embedded/Report/r1/Own.png' } as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      { description: '![x](embedded/Report/r1/own.png)' },
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(loadFile).toHaveBeenCalledWith(userContext, user, 'embedded/Report/r1/own.png');
    expect(rewritten.description).toContain('data:image/png;base64,Zm9v');
    expect(getFileContent).toHaveBeenCalledTimes(1);
    expect(getFileContent).toHaveBeenCalledWith('embedded/Report/r1/Own.png', 'base64');
  });

  it('should keep the original URI and skip the file read when the file is not readable by the user', async () => {
    vi.mocked(loadFile).mockResolvedValue(undefined);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = { description: '![x](embedded/Report/r1/own.png)' };
    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(loadFile).toHaveBeenCalledTimes(1);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should keep the original URI without retrying when the access check refuses the file', async () => {
    vi.mocked(loadFile).mockRejectedValue(FunctionalError('File not found or restricted'));
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = { description: '![x](embedded/Report/r1/own.png)' };
    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(loadFile).toHaveBeenCalledTimes(1);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should retry the access check after a transient error and then inline the image', async () => {
    vi.mocked(loadFile)
      .mockRejectedValueOnce(new Error('transient-db-error'))
      .mockResolvedValueOnce({ id: 'embedded/Report/r1/own.png' } as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      { description: '![x](embedded/Report/r1/own.png)' },
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(loadFile).toHaveBeenCalledTimes(2);
    expect(rewritten.description).toContain('data:image/png;base64,Zm9v');
  });

  it('should keep the original URI when the access check keeps failing with a transient error', async () => {
    vi.mocked(loadFile).mockRejectedValue(new Error('db-down'));

    const payload = { description: '![x](embedded/Report/r1/own.png)' };
    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(loadFile).toHaveBeenCalledTimes(5);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should read the content of the file key returned by the access check when it differs from the markdown path', async () => {
    vi.mocked(loadFile).mockResolvedValue({ id: 'draft/d-1/embedded/Report/r1/own.png' } as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      { description: '![x](embedded/Report/r1/own.png)' },
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(loadFile).toHaveBeenCalledTimes(1);
    expect(loadFile).toHaveBeenCalledWith(userContext, user, 'embedded/Report/r1/own.png');
    expect(getFileContent).toHaveBeenCalledTimes(1);
    expect(getFileContent).toHaveBeenCalledWith('draft/d-1/embedded/Report/r1/own.png', 'base64');
    expect(rewritten.description).toContain('data:image/png;base64,Zm9v');
  });

  it('should still inline a draft-prefixed path of the entity itself in the current draft on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      { ...userContext, draft_context: 'd-1' },
      user,
      { description: '![x](draft/d-1/embedded/Report/r1/own.png)' },
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toContain('data:image/png;base64,Zm9v');
    expect(getFileContent).toHaveBeenCalledWith('draft/d-1/embedded/Report/r1/own.png', 'base64');
  });

  it('should keep the original URI and skip the file read for a path of another draft on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = { description: '![x](draft/other-draft/embedded/Report/r1/own.png)' };
    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      { ...userContext, draft_context: 'd-1' },
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(loadFile).not.toHaveBeenCalled();
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should keep the original URI and skip the file read for a draft-prefixed path outside a draft context on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = { description: '![x](draft/d-1/embedded/Report/r1/own.png)' };
    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(loadFile).not.toHaveBeenCalled();
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should keep the original URI and skip the file read for a draft-prefixed path outside the entity prefix on export', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const payload = { description: '![x](draft/d-1/embedded/Report/other-id/other.png)' };
    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r1' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(loadFile).not.toHaveBeenCalled();
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should apply exponential retry throttle before succeeding to fetch embedded image', async () => {
    vi.mocked(getFileContent)
      .mockRejectedValueOnce(new Error('transient-1'))
      .mockRejectedValueOnce(new Error('transient-2'))
      .mockResolvedValueOnce('YmFzZTY0LW9r' as any);

    const payload = {
      description: '![x](embedded/Report/r-5/image-e.png)',
    };

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r-5' },
    );

    expect(rewritten.description).toContain('data:image/png;base64,YmFzZTY0LW9r');
    expect(getFileContent).toHaveBeenCalledTimes(3);
    expect(wait).toHaveBeenCalledTimes(2);
    expect(wait).toHaveBeenNthCalledWith(1, 200);
    expect(wait).toHaveBeenNthCalledWith(2, 400);
  });

  it('should cap exponential retry throttle at max backoff when fetch keeps failing', async () => {
    vi.mocked(getFileContent).mockRejectedValue(new Error('always-fails'));

    const payload = {
      description: '![x](embedded/Report/r-6/image-f.png)',
    };

    const rewritten = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      userContext,
      user,
      payload,
      { entityType: 'Report', entityId: 'r-6' },
    );

    expect(rewritten.description).toBe(payload.description);
    expect(getFileContent).toHaveBeenCalledTimes(5);
    expect(wait).toHaveBeenCalledTimes(4);
    expect(wait).toHaveBeenNthCalledWith(1, 200);
    expect(wait).toHaveBeenNthCalledWith(2, 400);
    expect(wait).toHaveBeenNthCalledWith(3, 800);
    expect(wait).toHaveBeenNthCalledWith(4, 1500);
  });
});
