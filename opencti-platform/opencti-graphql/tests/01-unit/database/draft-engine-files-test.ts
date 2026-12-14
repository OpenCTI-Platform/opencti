import { beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveDraftUpdateFiles } from '../../../src/database/draft-engine';
import { loadFile } from '../../../src/database/file-storage';
import { getFileContent } from '../../../src/database/raw-file-storage';
import { FunctionalError } from '../../../src/config/errors';
import { EditOperation } from '../../../src/generated/graphql';

vi.mock('../../../src/database/file-storage', () => ({
  loadFile: vi.fn(),
}));

vi.mock('../../../src/database/raw-file-storage', () => ({
  getFileContent: vi.fn(),
}));

vi.mock('../../../src/database/middleware', () => ({
  storeLoadByIdWithRefs: vi.fn(),
  updateAttributeFromLoadedWithRefs: vi.fn(),
}));

vi.mock('../../../src/database/middlewareEmbeddedImages', () => ({
  rewriteMarkdownPatchUpdatesForExport: vi.fn(async (_context: unknown, _user: unknown, updates: unknown) => updates),
}));

const buildLoadedFile = (id: string) => ({ id, name: id.split('/').pop(), metaData: { version: '2024', mimetype: 'text/plain', file_markings: [] } });

describe('draft-engine resolveDraftUpdateFiles', () => {
  const user = { id: 'user-1' } as any;
  const context = { user } as any;
  const buildFileAddPatch = (fileIds: string[]) => [{ key: 'x_opencti_files', operation: EditOperation.Add, value: fileIds }];
  const findFileAddPatch = (patches: any[]) => patches.find((patch) => patch.key === 'x_opencti_files');

  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('should add the content of the files the user can read', async () => {
    vi.mocked(loadFile).mockImplementation((async (_ctx: unknown, _user: unknown, path: string) => buildLoadedFile(path)) as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const patches = await resolveDraftUpdateFiles(context, user, buildFileAddPatch(['import/Report/r1/a.txt']) as any);

    expect(findFileAddPatch(patches).value).toEqual([
      { name: 'a.txt', data: 'Zm9v', version: '2024', mime_type: 'text/plain', object_marking_refs: [], no_trigger_import: true },
    ]);
  });

  it('should skip a refused file without reading its content and keep the other files', async () => {
    vi.mocked(loadFile).mockImplementation((async (_ctx: unknown, _user: unknown, path: string) => {
      if (path === 'import/Report/r1/refused.txt') {
        throw FunctionalError('File not found or restricted');
      }
      return buildLoadedFile(path);
    }) as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const patches = await resolveDraftUpdateFiles(context, user, buildFileAddPatch(['import/Report/r1/refused.txt', 'import/Report/r1/ok.txt']) as any);

    expect(findFileAddPatch(patches).value.map((file: any) => file.name)).toEqual(['ok.txt']);
    expect(getFileContent).toHaveBeenCalledTimes(1);
    expect(getFileContent).toHaveBeenCalledWith('import/Report/r1/ok.txt', 'base64');
  });

  it('should not read the content of a file the access check returns nothing for', async () => {
    vi.mocked(loadFile).mockResolvedValue(undefined);

    const patches = await resolveDraftUpdateFiles(context, user, buildFileAddPatch(['import/Report/r1/missing.txt']) as any);

    expect(findFileAddPatch(patches).value).toEqual([]);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should rethrow an error that is not a refusal', async () => {
    vi.mocked(loadFile).mockRejectedValue(new Error('db-down'));

    await expect(resolveDraftUpdateFiles(context, user, buildFileAddPatch(['import/Report/r1/a.txt']) as any)).rejects.toThrow('db-down');
  });
});
