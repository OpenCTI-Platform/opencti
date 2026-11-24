import { describe, expect, it, vi } from 'vitest';
import { LIST_COLUMNS_MAX_COLUMNS, LIST_COLUMNS_MAX_LISTS, LIST_COLUMNS_MAX_SIZE, validateListColumns } from '../../../../src/modules/user/user-listColumns';
import { meEditField } from '../../../../src/modules/user/user-domain';
import { enforceEnableFeatureFlag } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/utils/access', async () => {
  const actual: any = await vi.importActual('../../../../src/utils/access');
  return { ...actual, enforceEnableFeatureFlag: vi.fn() };
});

const column = (id = 'name', visible = true, percentWidth = 20) => ({ id, visible, percentWidth });
const toValue = (config: unknown) => JSON.stringify(config);

describe('validateListColumns', () => {
  it('should accept columns of lists, custom fields and an empty configuration', () => {
    expect(() => validateListColumns(toValue({}))).not.toThrow();
    expect(() => validateListColumns(toValue({
      'view-reports': [column('name'), column('objectAssignee', false, 12.5), column('x_opencti_cf_score', true, 0)],
      'container-0ab4-stixDomainObjects': [],
    }))).not.toThrow();
  });

  it('should not check the attributes designated by the columns', () => {
    expect(() => validateListColumns(toValue({ 'view-reports': [column('x_opencti_cf_deleted_field')] }))).not.toThrow();
  });

  it('should reject a value that is not a JSON object', () => {
    expect(() => validateListColumns(undefined)).toThrowError('The list columns are not valid');
    expect(() => validateListColumns('{not json')).toThrowError('it is not a JSON');
    expect(() => validateListColumns('[]')).toThrowError('a JSON object keyed by list is expected');
    expect(() => validateListColumns('null')).toThrowError('a JSON object keyed by list is expected');
    expect(() => validateListColumns('"text"')).toThrowError('a JSON object keyed by list is expected');
  });

  it('should reject columns that are not an array of well formed columns', () => {
    expect(() => validateListColumns(toValue({ list: 'name' }))).toThrowError('must be an array');
    expect(() => validateListColumns(toValue({ list: ['name'] }))).toThrowError('must be an object');
    expect(() => validateListColumns(toValue({ list: [{ ...column(), extra: 1 }] }))).toThrowError('unknown property');
    expect(() => validateListColumns(toValue({ list: [column('bad id')] }))).toThrowError('invalid id');
    expect(() => validateListColumns(toValue({ list: [column('a'.repeat(129))] }))).toThrowError('invalid id');
    expect(() => validateListColumns(toValue({ list: [{ id: 'name', visible: 'yes', percentWidth: 10 }] }))).toThrowError('must be a boolean');
    expect(() => validateListColumns(toValue({ list: [{ id: 'name', visible: true, percentWidth: '10' }] }))).toThrowError('between 0 and 100');
    expect(() => validateListColumns(toValue({ list: [column('name', true, -1)] }))).toThrowError('between 0 and 100');
    expect(() => validateListColumns(toValue({ list: [column('name', true, 101)] }))).toThrowError('between 0 and 100');
  });

  it('should reject a list key that is empty or too long', () => {
    expect(() => validateListColumns(toValue({ '': [column()] }))).toThrowError('invalid length');
    expect(() => validateListColumns(toValue({ ['a'.repeat(201)]: [column()] }))).toThrowError('invalid length');
  });

  it('should enforce the limits of lists, columns and size', () => {
    const lists = Object.fromEntries(Array.from({ length: LIST_COLUMNS_MAX_LISTS + 1 }, (_, i) => [`list-${i}`, []]));
    expect(() => validateListColumns(toValue(lists))).toThrowError('lists');
    const columns = Array.from({ length: LIST_COLUMNS_MAX_COLUMNS + 1 }, (_, i) => column(`attribute_${i}`));
    expect(() => validateListColumns(toValue({ list: columns }))).toThrowError('columns');
    expect(() => validateListColumns(toValue({ list: [column()] }).padEnd(LIST_COLUMNS_MAX_SIZE + 1, ' '))).toThrowError('characters');
  });
});

describe('meEditField on list_columns', () => {
  const context = { user: { id: 'user-id' } } as AuthContext;
  const user = { id: 'user-id' } as AuthUser;

  it('should be refused when the feature is disabled', async () => {
    vi.mocked(enforceEnableFeatureFlag).mockImplementationOnce(() => {
      throw new Error('Feature is disabled');
    });
    const input = [{ key: 'list_columns', value: [toValue({})] }];
    await expect(meEditField(context, user, 'user-id', input)).rejects.toThrowError('Feature is disabled');
    expect(enforceEnableFeatureFlag).toHaveBeenCalledWith('DATATABLE_VIEWS');
  });

  it('should validate the structure when the feature is enabled', async () => {
    const wrongInputs = [
      [{ key: 'list_columns', value: ['{not json'] }],
      [{ key: 'list_columns', value: [toValue({}), toValue({})] }],
      [{ key: 'list_columns', value: [] }],
    ];
    for (const input of wrongInputs) {
      await expect(meEditField(context, user, 'user-id', input)).rejects.toThrowError('The list columns are not valid');
    }
  });
});
