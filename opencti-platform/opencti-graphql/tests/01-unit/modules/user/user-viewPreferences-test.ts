import { beforeEach, describe, expect, it, vi } from 'vitest';
import { validateViewPreferences, VIEW_PREFERENCES_MAX_LISTS, VIEW_PREFERENCES_MAX_PINNED, VIEW_PREFERENCES_MAX_SIZE } from '../../../../src/modules/user/user-viewPreferences';
import { meEditField } from '../../../../src/modules/user/user-domain';
import { enforceEnableFeatureFlag } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/utils/access', async () => {
  const actual: any = await vi.importActual('../../../../src/utils/access');
  return { ...actual, enforceEnableFeatureFlag: vi.fn() };
});

const toValue = (preferences: unknown) => JSON.stringify(preferences);

describe('validateViewPreferences', () => {
  it('should accept no list, the default view of a list and its pinned views', () => {
    expect(() => validateViewPreferences(toValue({}))).not.toThrow();
    expect(() => validateViewPreferences(toValue({
      'view-reports': { default: 'b0d4f6f0-a1ce-4a4c-8a7d-1d2c0ac1a7a1', pinned: ['b0d4f6f0-a1ce-4a4c-8a7d-1d2c0ac1a7a1', 'f3e2c1d0-aaaa-bbbb-cccc-ddddeeeeffff'] },
      'view-malwares': { pinned: [] },
    }))).not.toThrow();
  });

  it('should reject what is not a JSON object keyed by list', () => {
    expect(() => validateViewPreferences(undefined)).toThrowError('JSON string is expected');
    expect(() => validateViewPreferences('{not json')).toThrowError('not a JSON');
    expect(() => validateViewPreferences('[]')).toThrowError('keyed by list');
    expect(() => validateViewPreferences(toValue({ list: [] }))).toThrowError('must be an object');
    expect(() => validateViewPreferences(toValue({ '': {} }))).toThrowError('list key');
  });

  it('should reject malformed preferences of a list', () => {
    expect(() => validateViewPreferences(toValue({ list: { other: 1 } }))).toThrowError('unknown property');
    expect(() => validateViewPreferences(toValue({ list: { default: 12 } }))).toThrowError('invalid id');
    expect(() => validateViewPreferences(toValue({ list: { default: 'bad id' } }))).toThrowError('invalid id');
    expect(() => validateViewPreferences(toValue({ list: { pinned: 'id' } }))).toThrowError('must be an array');
    expect(() => validateViewPreferences(toValue({ list: { pinned: ['id', ''] } }))).toThrowError('invalid id');
  });

  it('should reject preferences over the limits', () => {
    const lists = Object.fromEntries(Array.from({ length: VIEW_PREFERENCES_MAX_LISTS + 1 }, (_, i) => [`list-${i}`, {}]));
    expect(() => validateViewPreferences(toValue(lists))).toThrowError('lists');
    const pinned = Array.from({ length: VIEW_PREFERENCES_MAX_PINNED + 1 }, (_, i) => `view-${i}`);
    expect(() => validateViewPreferences(toValue({ list: { pinned } }))).toThrowError('pinned views');
    expect(() => validateViewPreferences(toValue({ list: {} }).padEnd(VIEW_PREFERENCES_MAX_SIZE + 1, ' '))).toThrowError('characters');
  });
});

describe('meEditField on datatable_view_preferences', () => {
  const context = { user: { id: 'user-id' } } as AuthContext;
  const user = { id: 'user-id' } as AuthUser;

  beforeEach(() => vi.clearAllMocks());

  it('should be refused when the feature is disabled', async () => {
    vi.mocked(enforceEnableFeatureFlag).mockImplementationOnce(() => {
      throw new Error('Feature is disabled');
    });
    const input = [{ key: 'datatable_view_preferences', value: [toValue({})] }];
    await expect(meEditField(context, user, 'user-id', input)).rejects.toThrowError('Feature is disabled');
    expect(enforceEnableFeatureFlag).toHaveBeenCalledWith('DATATABLE_VIEWS');
  });

  it('should validate the structure when the feature is enabled', async () => {
    const wrongInputs = [
      [{ key: 'datatable_view_preferences', value: ['{not json'] }],
      [{ key: 'datatable_view_preferences', value: [toValue({}), toValue({})] }],
      [{ key: 'datatable_view_preferences', value: [] }],
    ];
    for (const input of wrongInputs) {
      await expect(meEditField(context, user, 'user-id', input)).rejects.toThrowError('The view preferences are not valid');
    }
  });
});
