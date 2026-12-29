import { describe, expect, it } from 'vitest';
// Registers all entity/relation modules so the schema definitions are populated (in-memory only)
import '../../../../src/modules/index';
import {
  checkApiDistributionField,
  checkApiFilterGroup,
  checkApiFilterGroupString,
  checkApiFilterKey,
  getNonFilterableAttributeNames,
} from '../../../../src/utils/filtering/filtering-utils';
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
  it('rejects wildcard keys outside the relation keys (#20945)', () => {
    ['context_data.*', 'context_data.inpu*', 'context_data.input*', 'draft_change.*', 'x_opencti_*', 'name*', '*', '*.*', 'rel_*.inferred*', 'rel_related-*.*', 'rel_related-to.*.*'].forEach((k) => {
      expect(() => checkApiFilterKey(ADMIN_USER, k), k).toThrow('Incorrect filter keys not filterable');
    });
  });
  it('accepts the relation keys with a wildcard (#20945)', () => {
    ['rel_*.*', 'rel_related-to.*', 'rel_object-label.*', 'rel_object-marking.*', 'rel_located-at.*', 'rel_external-reference.*', 'rel_object-label.internal_id', 'rel_related-to.inferred_id'].forEach((k) => {
      expect(() => checkApiFilterKey(ADMIN_USER, k), k).not.toThrow();
    });
  });
  it('rejects a dotted key resolving to a non-filterable sub-field (#20945)', () => {
    ['draft_change.draft_updates_patch', 'hashes.TLSH', 'connections.role', 'draft_change.unknown_field', 'draft_change.draft_updates_patch.sub'].forEach((k) => {
      expect(() => checkApiFilterKey(ADMIN_USER, k), k).toThrow('Incorrect filter keys not filterable');
    });
  });
  it('accepts a dotted key resolving to filterable sub-fields (#20945)', () => {
    ['draft_change', 'draft_change.draft_operation', 'hashes.MD5', 'hashes.SHA-256', 'authorized_members.id', 'restricted_members.id'].forEach((k) => {
      expect(() => checkApiFilterKey(ADMIN_USER, k), k).not.toThrow();
    });
  });
  it('accepts the filters built automatically for a draft list (#20945)', () => {
    const draftListFilters = {
      mode: 'and',
      filters: [
        { key: 'entity_type', values: ['Stix-Core-Object'], operator: 'eq', mode: 'or' },
        { key: 'draft_ids', values: ['draft-id'] },
        { key: 'draft_change', operator: 'not_nil', values: [] },
      ],
      filterGroups: [],
    } as unknown as FilterGroup;
    expect(() => checkApiFilterGroup(ADMIN_USER, draftListFilters)).not.toThrow();
  });
  it('accepts the keys the front end keeps on every list (#20945)', () => {
    ['entity_type', 'authorized_members.id', 'user_id', 'internal_id', 'entity_id', 'ids', 'bulkSearchKeywords', 'draft_ids', 'draft_change', 'pir_score', 'last_pir_score_date'].forEach((k) => {
      expect(() => checkApiFilterKey(ADMIN_USER, k), k).not.toThrow();
    });
  });
  it('accepts the keys used by the API clients (#20945)', () => {
    // lang: multi keys report search, external_id and result_name: client library lookups,
    // filters: instance triggers looked up by entity id, main_entity_id: trash lookups
    ['lang', 'external_id', 'result_name', 'filters', 'main_entity_id'].forEach((k) => {
      expect(() => checkApiFilterKey(ADMIN_USER, k), k).not.toThrow();
    });
  });
  it('accepts template_id to filter statuses (#21485)', () => {
    expect(() => checkApiFilterKey(ADMIN_USER, 'template_id')).not.toThrow();
    expect(() => checkApiFilterGroup(ADMIN_USER, groupOf('template_id', ['status-template--1']))).not.toThrow();
  });
  it('rejects a stored filter with a malformed filter entry or key as a bad input (#20945)', () => {
    const expectBadInput = (value: string) => {
      let error: any;
      try {
        checkApiFilterGroupString(ADMIN_USER, value);
      } catch (e) {
        error = e;
      }
      expect(error?.extensions?.code, value).toEqual('BAD_USER_INPUT_ERROR');
    };
    expectBadInput('{"mode":"and","filters":[null],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":["entity_type"],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[{"values":["x"]}],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[{"key":null,"values":["x"]}],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[{"key":5,"values":["x"]}],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[{"key":[5],"values":["x"]}],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[{"key":["entity_type",null],"values":["x"]}],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[{"key":{"a":1},"values":["x"]}],"filterGroups":[]}');
    expectBadInput('{"mode":"and","filters":[],"filterGroups":[{"mode":"and","filters":[{"key":[""],"values":[]}],"filterGroups":[]}]}');
  });
  it('ignores empty and unparsable stored filters', () => {
    [undefined, null, '', 'not json'].forEach((value) => {
      expect(() => checkApiFilterGroupString(ADMIN_USER, value)).not.toThrow();
    });
  });

  it('accepts the attributes of the dashboard widgets as distribution fields, even when not filterable (#20945)', () => {
    ['entity_type', 'x_mitre_id', 'latitude', 'longitude', 'created-by.internal_id'].forEach((field) => {
      expect(() => checkApiDistributionField(userWith('KNOWLEDGE'), field)).not.toThrow();
    });
  });

  it('rejects an empty distribution field and the restricted ones for a non-admin user (#20945)', () => {
    expect(() => checkApiDistributionField(ADMIN_USER, '')).toThrow('Invalid distribution field');
    expect(() => checkApiDistributionField(userWith('KNOWLEDGE'), 'user_email')).toThrow('Restricted filter keys');
    expect(() => checkApiDistributionField(userWith(SETTINGS_SET_ACCESSES), 'user_email')).not.toThrow();
  });
});
