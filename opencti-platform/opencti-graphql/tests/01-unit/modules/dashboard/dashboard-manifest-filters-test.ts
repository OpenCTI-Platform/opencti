import { describe, expect, it } from 'vitest';
// Registers all entity/relation modules so the schema definitions are populated (in-memory only)
import '../../../../src/modules/index';
import { checkManifestFilters } from '../../../../src/modules/dashboard/dashboard-utils';
import { toB64 } from '../../../../src/utils/base64';
import { SETTINGS_SET_ACCESSES } from '../../../../src/utils/access';
import type { AuthUser } from '../../../../src/types/user';

const userWith = (...capabilities: string[]) => ({ id: 'user-id', capabilities: capabilities.map((name) => ({ name })) }) as unknown as AuthUser;
const NOT_FILTERABLE = 'Incorrect filter keys not filterable';
const RESTRICTED = 'Restricted filter keys';

const groupOn = (key: string) => ({ mode: 'and', filters: [{ key: [key], operator: 'eq', values: ['test'], mode: 'or' }], filterGroups: [] });
const manifestOf = (selection: Record<string, unknown>) => toB64({
  widgets: { w1: { id: 'w1', type: 'number', dataSelection: [selection], parameters: {}, layout: {} } },
  config: {},
});

describe('checkManifestFilters', () => {
  const user = userWith('KNOWLEDGE');
  it('ignores an empty or unreadable manifest', () => {
    expect(() => checkManifestFilters(user, undefined)).not.toThrow();
    expect(() => checkManifestFilters(user, null)).not.toThrow();
    expect(() => checkManifestFilters(user, '')).not.toThrow();
    expect(() => checkManifestFilters(user, 'not-base64-json')).not.toThrow();
  });
  it('accepts filterable keys in filters, dynamicFrom and dynamicTo', () => {
    const selection = { filters: groupOn('entity_type'), dynamicFrom: groupOn('entity_type'), dynamicTo: groupOn('entity_type') };
    expect(() => checkManifestFilters(user, manifestOf(selection))).not.toThrow();
  });
  it.each(['filters', 'dynamicFrom', 'dynamicTo'])('rejects a non-filterable key in %s', (field) => {
    expect(() => checkManifestFilters(user, manifestOf({ [field]: groupOn('x_opencti_graph_data') }))).toThrow(NOT_FILTERABLE);
  });
  it.each(['filters', 'dynamicFrom', 'dynamicTo'])('checks %s given as a json string', (field) => {
    expect(() => checkManifestFilters(user, manifestOf({ [field]: JSON.stringify(groupOn('x_opencti_graph_data')) }))).toThrow(NOT_FILTERABLE);
    expect(() => checkManifestFilters(user, manifestOf({ [field]: JSON.stringify(groupOn('entity_type')) }))).not.toThrow();
  });
  it('checks user_email with the capabilities of the writing user', () => {
    const manifest = manifestOf({ filters: groupOn('user_email') });
    expect(() => checkManifestFilters(user, manifest)).toThrow(RESTRICTED);
    expect(() => checkManifestFilters(userWith(SETTINGS_SET_ACCESSES), manifest)).not.toThrow();
  });
});
