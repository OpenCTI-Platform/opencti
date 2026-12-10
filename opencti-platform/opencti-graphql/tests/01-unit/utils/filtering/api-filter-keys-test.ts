import { describe, expect, it } from 'vitest';
// Registers all entity/relation modules so the schema definitions are populated (in-memory only)
import '../../../../src/modules/index';
import { checkApiFilterGroup, checkApiFilterGroupString, checkApiFilterKey, getNonFilterableAttributeNames } from '../../../../src/utils/filtering/filtering-utils';
import { SETTINGS_SET_ACCESSES, VIRTUAL_ORGANIZATION_ADMIN } from '../../../../src/utils/access';
import type { FilterGroup } from '../../../../src/generated/graphql';
import type { AuthUser } from '../../../../src/types/user';

const userWith = (...capabilities: string[]) => ({ id: 'user-id', capabilities: capabilities.map((name) => ({ name })) }) as unknown as AuthUser;
const ADMIN_USER = userWith('BYPASS');
const groupOf = (key: string, values: any[] = ['x']): FilterGroup => ({ mode: 'and', filters: [{ key: [key], values }], filterGroups: [] } as unknown as FilterGroup);

describe('API filter keys validation', () => {
  it('rejects a non-filterable attribute', () => {
    expect(() => checkApiFilterGroup(ADMIN_USER, groupOf('x_opencti_graph_data'))).toThrow('Incorrect filter keys not filterable');
    expect(() => checkApiFilterKey(ADMIN_USER, 'x_opencti_graph_data.sub')).toThrow('Incorrect filter keys not filterable');
  });
  it('rejects a non-filterable attribute in a nested filter group', () => {
    const group = { mode: 'and', filters: [], filterGroups: [groupOf('x_opencti_graph_data')] } as unknown as FilterGroup;
    expect(() => checkApiFilterGroup(ADMIN_USER, group)).toThrow('Incorrect filter keys not filterable');
  });
  it('rejects a non-filterable attribute nested in a dynamic filter value', () => {
    ['dynamicFrom', 'dynamicTo'].forEach((key) => {
      expect(() => checkApiFilterGroup(ADMIN_USER, groupOf(key, [groupOf('x_opencti_graph_data')]))).toThrow('Incorrect filter keys not filterable');
    });
  });
  it('rejects a non-filterable attribute nested in a regardingOf dynamic sub-filter', () => {
    const regardingOf = groupOf('regardingOf', [
      { key: 'relationship_type', values: ['related-to'] },
      { key: 'dynamic', values: [groupOf('x_opencti_graph_data')] },
    ]);
    expect(() => checkApiFilterGroup(ADMIN_USER, regardingOf)).toThrow('Incorrect filter keys not filterable');
  });
  it('accepts filterable, special, relation and custom field keys', () => {
    ['entity_type', 'id', 'internal_id', 'standard_id', 'authorized_authorities', 'objectLabel', 'regardingOf', 'rel_related-to.*', 'x_opencti_cf_test'].forEach((k) => {
      expect(() => checkApiFilterGroup(ADMIN_USER, groupOf(k))).not.toThrow();
    });
  });
  it('accepts empty filter groups', () => {
    expect(() => checkApiFilterGroup(ADMIN_USER, null)).not.toThrow();
    expect(() => checkApiFilterGroup(ADMIN_USER, undefined)).not.toThrow();
  });
  it('builds a cached set of non-filterable names', () => {
    const names = getNonFilterableAttributeNames();
    expect(names.has('x_opencti_graph_data')).toBe(true);
    expect(names.has('entity_type')).toBe(false);
    expect(getNonFilterableAttributeNames()).toBe(names);
  });
  it('rejects a restricted filter key for a non-admin user', () => {
    expect(() => checkApiFilterGroup(userWith('KNOWLEDGE'), groupOf('user_email'))).toThrow('Restricted filter keys');
  });
  it('accepts a restricted filter key for an access manager and an org admin', () => {
    expect(() => checkApiFilterGroup(userWith(SETTINGS_SET_ACCESSES), groupOf('user_email'))).not.toThrow();
    expect(() => checkApiFilterGroup(userWith(VIRTUAL_ORGANIZATION_ADMIN), groupOf('user_email'))).not.toThrow();
    expect(() => checkApiFilterGroup(ADMIN_USER, groupOf('user_email'))).not.toThrow();
  });
  it('accepts the context data keys used to filter the history', () => {
    ['context_data.id', 'context_data.entity_type'].forEach((k) => {
      expect(() => checkApiFilterGroup(ADMIN_USER, groupOf(k))).not.toThrow();
    });
  });
  it('accepts the alias keys used by the workbench', () => {
    ['aliases', 'x_opencti_aliases'].forEach((k) => {
      expect(() => checkApiFilterGroup(ADMIN_USER, groupOf(k))).not.toThrow();
    });
  });
  it('accepts the sub-paths of context data used by the history', () => {
    ['context_data.from_id', 'context_data.to_id', 'context_data.message', 'context_data.labels_ids'].forEach((k) => {
      expect(() => checkApiFilterGroup(ADMIN_USER, groupOf(k))).not.toThrow();
    });
  });
  it('rejects the raw inputs of context data', () => {
    ['context_data.input', 'context_data.input.key'].forEach((k) => {
      expect(() => checkApiFilterGroup(ADMIN_USER, groupOf(k))).toThrow('Incorrect filter keys not filterable');
    });
  });
  it('checks stored filters given as a string', () => {
    expect(() => checkApiFilterGroupString(ADMIN_USER, JSON.stringify(groupOf('x_opencti_graph_data')))).toThrow('Incorrect filter keys not filterable');
    expect(() => checkApiFilterGroupString(ADMIN_USER, JSON.stringify(groupOf('entity_type')))).not.toThrow();
  });
  it('rejects a malformed stored filter group as a bad input', () => {
    const expectBadInput = (value: string) => {
      let error: any;
      try {
        checkApiFilterGroupString(ADMIN_USER, value);
      } catch (e) {
        error = e;
      }
      expect(error?.extensions?.code).toEqual('BAD_USER_INPUT_ERROR');
    };
    expectBadInput('{"mode":"and","filters":{},"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[],"filterGroups":"x"}');
    expectBadInput('{"mode":"and","filters":[],"filterGroups":[{"filters":{}}]}');
    expectBadInput('{"mode":"and","filters":[{"key":["entity_type"],"values":"x"}],"filterGroups":[]}');
  });
  it('ignores empty and unparsable stored filters', () => {
    [undefined, null, '', 'not json'].forEach((value) => {
      expect(() => checkApiFilterGroupString(ADMIN_USER, value)).not.toThrow();
    });
  });
});
