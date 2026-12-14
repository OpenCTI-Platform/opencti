import { beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveStixFilesContent } from '../../../src/database/middlewareStixFiles';
import { loadFile } from '../../../src/database/file-storage';
import { getFileContent } from '../../../src/database/raw-file-storage';
import { FunctionalError } from '../../../src/config/errors';

vi.mock('../../../src/database/file-storage', () => ({
  loadFile: vi.fn(),
}));

vi.mock('../../../src/database/raw-file-storage', () => ({
  getFileContent: vi.fn(),
}));

describe('middlewareStixFiles resolveStixFilesContent', () => {
  const user = { id: 'user-1' } as any;
  const context = { user } as any;

  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(loadFile).mockImplementation((async (_ctx: unknown, _user: unknown, path: string) => ({ id: path })) as any);
  });

  it('should check read access before reading the content of an attached file', async () => {
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const resolved = await resolveStixFilesContent(context, user, [{ uri: '/storage/get/import/Report/r1/own.pdf', name: 'own.pdf' }]);

    expect(loadFile).toHaveBeenCalledWith(context, user, 'import/Report/r1/own.pdf');
    expect(getFileContent).toHaveBeenCalledWith('import/Report/r1/own.pdf', 'base64');
    expect(resolved).toEqual([{ uri: '/storage/get/import/Report/r1/own.pdf', name: 'own.pdf', data: 'Zm9v', no_trigger_import: true }]);
  });

  it('should read the content of the file key returned by the access check', async () => {
    vi.mocked(loadFile).mockResolvedValue({ id: 'draft/d-1/import/Report/r1/own.pdf' } as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    await resolveStixFilesContent(context, user, [{ uri: '/storage/get/import/Report/r1/own.pdf' }]);

    expect(getFileContent).toHaveBeenCalledWith('draft/d-1/import/Report/r1/own.pdf', 'base64');
  });

  it('should drop a file the user cannot read and skip its content read', async () => {
    vi.mocked(loadFile).mockRejectedValue(FunctionalError('File not found or restricted'));
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const resolved = await resolveStixFilesContent(context, user, [{ uri: '/storage/get/import/Report/other/secret.pdf' }]);

    expect(resolved).toEqual([]);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should drop a file when the access check returns nothing', async () => {
    vi.mocked(loadFile).mockResolvedValue(undefined);

    const resolved = await resolveStixFilesContent(context, user, [{ uri: '/storage/get/import/Report/other/secret.pdf' }]);

    expect(resolved).toEqual([]);
    expect(getFileContent).not.toHaveBeenCalled();
  });

  it('should keep the readable files when another one is refused', async () => {
    vi.mocked(loadFile).mockImplementation((async (_ctx: unknown, _user: unknown, path: string) => {
      if (path === 'import/Report/r1/refused.pdf') {
        throw FunctionalError('File not found or restricted');
      }
      return { id: path };
    }) as any);
    vi.mocked(getFileContent).mockResolvedValue('Zm9v' as any);

    const resolved = await resolveStixFilesContent(context, user, [
      { uri: '/storage/get/import/Report/r1/refused.pdf' },
      { uri: '/storage/get/import/Report/r1/ok.pdf' },
    ]);

    expect(resolved.map((file) => file.uri)).toEqual(['/storage/get/import/Report/r1/ok.pdf']);
    expect(getFileContent).toHaveBeenCalledTimes(1);
  });

  it('should rethrow an error that is not a refusal', async () => {
    vi.mocked(loadFile).mockRejectedValue(new Error('db-down'));

    await expect(resolveStixFilesContent(context, user, [{ uri: '/storage/get/import/Report/r1/own.pdf' }])).rejects.toThrow('db-down');
    expect(getFileContent).not.toHaveBeenCalled();
  });
});
