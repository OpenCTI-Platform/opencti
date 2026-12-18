import { describe, expect, it, vi } from 'vitest';
import '../../../../src/modules/index';
import { findDataTableAttributes, findDataTableAttributeValues } from '../../../../src/modules/dataTableView/dataTableView-attributes';
import { enforceEnableFeatureFlag } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/utils/access', async () => {
  const actual: any = await vi.importActual('../../../../src/utils/access');
  const disabled = () => {
    throw new Error('Feature is disabled');
  };
  return { ...actual, enforceEnableFeatureFlag: vi.fn(disabled) };
});

const context = { user: { id: 'user-id' } } as AuthContext;
const user = { id: 'user-id', groups: [], organizations: [], roles: [], capabilities: [] } as unknown as AuthUser;

describe('DataTableView attributes when the feature is disabled', () => {
  it('should refuse to list the attributes of an entity type', async () => {
    await expect(findDataTableAttributes(context, user, 'Malware')).rejects.toThrowError('Feature is disabled');
    expect(enforceEnableFeatureFlag).toHaveBeenCalledWith('DATATABLE_COLUMNS');
  });

  it('should refuse to load the values of the attributes of rows', async () => {
    await expect(findDataTableAttributeValues(context, user, ['row-1'], ['name'])).rejects.toThrowError('Feature is disabled');
  });
});
