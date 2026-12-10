import { beforeEach, describe, expect, it, vi } from 'vitest';

// The stored document of a file is read through storeLoadById
vi.mock('../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/database/middleware-loader')>()),
  storeLoadById: vi.fn(),
  internalLoadById: vi.fn(async () => ({ id: 'entity-id' })),
}));

import { storeLoadById } from '../../../src/database/middleware-loader';
import { loadFile } from '../../../src/database/file-storage';
import type { AuthContext, AuthUser } from '../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const userWith = (...capabilities: string[]) => ({ id: 'user-id', capabilities: capabilities.map((name) => ({ name })) }) as AuthUser;
const adminUser = userWith('BYPASS');
const importer = userWith('KNOWLEDGE', 'KNOWLEDGE_KNASKIMPORT');
const analyst = userWith('KNOWLEDGE');

const RESTRICTED = 'File not found or restricted';
const globalWorkbench = 'import/pending/workbench.json';
const attachedWorkbench = 'import/pending/Malware/entity-id/workbench.json';
const supportFile = 'support/package/file.zip';
const storedFiles: Record<string, { entity_id?: string }> = {
  [globalWorkbench]: {},
  [attachedWorkbench]: { entity_id: 'entity-id' },
  [supportFile]: {},
  [`draft/draft-id/${globalWorkbench}`]: {},
};

// Like the internal_id lookup of the engine (string_normalizer: lowercase + asciifolding)
const normalize = (value: string) => value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

describe('loadFile path rules applied on the document actually found', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(storeLoadById).mockImplementation(async (_ctx, _user, id) => {
      const storedId = Object.keys(storedFiles).find((fileId) => normalize(fileId) === normalize(id as string));
      return (storedId ? { id: storedId, internal_id: storedId, metaData: storedFiles[storedId] } : undefined) as never;
    });
  });

  it.each([
    'Support/package/file.zip',
    'SUPPORT/PACKAGE/FILE.ZIP',
  ])('refuses the case variant %s of a support file to a user without SETTINGS_SUPPORT', async (variant) => {
    await expect(loadFile(context, analyst, variant)).rejects.toThrow(RESTRICTED);
    await expect(loadFile(context, analyst, variant, { dontThrow: true })).resolves.toBeUndefined();
  });

  it('returns the support file to a BYPASS user through a case variant', async () => {
    expect((await loadFile(context, adminUser, 'Support/package/file.zip'))?.internal_id).toBe(supportFile);
  });

  it.each([
    globalWorkbench,
    'Import/Pending/workbench.json',
    `draft/draft-id/${globalWorkbench}`,
  ])('refuses the global workbench %s to a knowledge user without the import capability', async (path) => {
    await expect(loadFile(context, analyst, path)).rejects.toThrow(RESTRICTED);
    await expect(loadFile(context, analyst, path, { dontThrow: true })).resolves.toBeUndefined();
  });

  it('serves the global workbench to a user holding the import capability', async () => {
    expect((await loadFile(context, importer, 'Import/Pending/workbench.json'))?.internal_id).toBe(globalWorkbench);
  });

  it('serves a workbench attached to an entity to a knowledge user', async () => {
    expect((await loadFile(context, analyst, attachedWorkbench))?.internal_id).toBe(attachedWorkbench);
  });
});
