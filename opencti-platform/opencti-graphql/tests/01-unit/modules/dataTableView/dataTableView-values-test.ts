import { beforeEach, describe, expect, it, vi } from 'vitest';
import '../../../../src/modules/index';
import { findDataTableAttributeValues } from '../../../../src/modules/dataTableView/dataTableView-attributes';
import { internalFindByIdsMapped } from '../../../../src/database/middleware-loader';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/utils/access', async () => {
  const actual: any = await vi.importActual('../../../../src/utils/access');
  return { ...actual, enforceEnableFeatureFlag: vi.fn() };
});
vi.mock('../../../../src/database/middleware-loader', async () => {
  const actual: any = await vi.importActual('../../../../src/database/middleware-loader');
  return { ...actual, internalFindByIdsMapped: vi.fn() };
});

const context = { user: { id: 'user-id' } } as AuthContext;
const user = { id: 'user-id', groups: [], organizations: [], roles: [], capabilities: [] } as unknown as AuthUser;
const ids = (count: number) => Array.from({ length: count }, (_, index) => `row-${index}`);
const loadedRows = (rowIds: string[]) => Object.fromEntries(rowIds.map((id) => [id, { id, internal_id: id, entity_type: 'Malware', name: id }]));

describe('findDataTableAttributeValues', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(internalFindByIdsMapped).mockImplementation(async (_context, _user, rowIds) => loadedRows(rowIds as string[]) as any);
  });

  it('should answer a row asked several times once, and load it once', async () => {
    const rows = await findDataTableAttributeValues(context, user, ['row-1', 'row-1', 'row-2', 'row-1'], ['name', 'name']);
    expect(rows.map(({ entity_id }) => entity_id)).toEqual(['row-1', 'row-2']);
    expect(rows[0].values.map(({ name }) => name)).toEqual(['name']);
    expect(vi.mocked(internalFindByIdsMapped).mock.calls[0][2]).toEqual(['row-1', 'row-2']);
  });

  it('should count the limits on the distinct rows and attributes, not on what is repeated', async () => {
    const repeated = Array.from({ length: 600 }, () => 'row-1');
    await expect(findDataTableAttributeValues(context, user, repeated, ['name'])).resolves.toHaveLength(1);
    const repeatedNames = Array.from({ length: 150 }, () => 'name');
    await expect(findDataTableAttributeValues(context, user, ['row-1'], repeatedNames)).resolves.toHaveLength(1);
  });

  it('should accept exactly 500 rows and 100 attributes, and refuse one more', async () => {
    const attributes = Array.from({ length: 100 }, (_, index) => `attribute${index}`);
    await expect(findDataTableAttributeValues(context, user, ids(500), attributes)).resolves.toHaveLength(500);
    await expect(findDataTableAttributeValues(context, user, ids(501), ['name'])).rejects.toThrow('Too many rows');
    await expect(findDataTableAttributeValues(context, user, ['row-1'], [...attributes, 'one_more'])).rejects.toThrow('Too many attributes');
  });
});
