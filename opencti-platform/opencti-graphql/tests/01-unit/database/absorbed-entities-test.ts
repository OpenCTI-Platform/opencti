import { describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import {
  adaptRelationshipToSurvivors,
  getExistenceLookupTypes,
  isRedirectedImport,
  keepReceivedTypeFirst,
  mergeRedirects,
  recordAbsorbedEntity,
  redirectInputsForUpsert,
  selectRedirectTarget,
} from '../../../src/database/absorbed-entities';
import type { AbsorbedEntity, StoreEntity } from '../../../src/types/store';
import type { AuthUser } from '../../../src/types/user';

const user = { id: 'user-1' } as AuthUser;
const DATE = '2026-12-22T10:00:00.000Z';
const entryOf = (key: string, overrides: Partial<AbsorbedEntity> = {}): AbsorbedEntity => ({
  id: key, entity_type: 'Malware', name: 'X', stix_ids: [], alias_ids: [`alias-${key}`], user_id: 'user-1', date: DATE, ...overrides,
});
const malware = (overrides: Record<string, unknown> = {}) => ({
  standard_id: 'malware--x', entity_type: 'Malware', name: 'X', x_opencti_stix_ids: ['malware--v4'], i_aliases_ids: ['alias-x'], ...overrides,
} as unknown as StoreEntity);

describe('RFC-OCTI-0013/TST-009 record of the absorbed entities', () => {
  it('records what the entity was, keyed by its former standard id', () => {
    const redirects = recordAbsorbedEntity(user, malware(), DATE, { standardId: 'tool--x', aliasIds: ['alias-tool'] });
    expect(redirects.absorbed_entities).toEqual([
      { id: 'malware--x', entity_type: 'Malware', name: 'X', stix_ids: ['malware--v4'], alias_ids: ['alias-x'], user_id: 'user-1', date: DATE },
    ]);
    expect(redirects.i_redirect_ids).toEqual(['alias-x']);
  });

  it('removes the entry of the type the entity goes back to, with its redirect ids', () => {
    const tool = malware({
      standard_id: 'tool--x',
      entity_type: 'Tool',
      x_opencti_stix_ids: ['malware--x', 'malware--v4'],
      i_aliases_ids: ['alias-tool'],
      absorbed_entities: [entryOf('malware--x', { stix_ids: ['malware--v4'], alias_ids: ['alias-x', 'alias-old'] })],
      i_redirect_ids: ['alias-x', 'alias-old'],
    });
    const redirects = recordAbsorbedEntity(user, tool, DATE, { standardId: 'malware--x', aliasIds: ['alias-x'] });
    expect(redirects.absorbed_entities.map((e) => [e.id, e.stix_ids])).toEqual([['tool--x', []]]);
    expect(redirects.i_redirect_ids).toEqual(['alias-tool']);
  });

  it('hands the entries of the sources on to the survivor, without its own id', () => {
    const survivor = { standard_id: 'tool--s', i_aliases_ids: ['alias-s'], absorbed_entities: [entryOf('malware--a')], i_redirect_ids: ['alias-malware--a'] };
    const source = {
      absorbed_entities: [entryOf('malware--a', { stix_ids: ['malware--v1'] }), entryOf('malware--b'), entryOf('tool--s')],
      i_redirect_ids: ['alias-malware--b', 'alias-tool--s', 'alias-s'],
    };
    const redirects = mergeRedirects(survivor, [source]);
    expect(redirects?.absorbed_entities.map((e) => [e.id, e.stix_ids])).toEqual([['malware--a', ['malware--v1']], ['malware--b', []]]);
    expect(redirects?.i_redirect_ids).toEqual(['alias-malware--a', 'alias-malware--b']);
  });

  it('changes nothing in a merge whose sources absorbed nothing', () => {
    expect(mergeRedirects({ standard_id: 'tool--s', absorbed_entities: [entryOf('malware--a')] }, [{}])).toBeUndefined();
  });

  it('removes an entry only when a perfect synchronization removes its key', () => {
    const survivor = malware({
      x_opencti_stix_ids: ['malware--a', 'malware--b'],
      absorbed_entities: [entryOf('malware--a'), entryOf('malware--b')],
      i_redirect_ids: ['alias-malware--a', 'alias-malware--b'],
    });
    const inputs = [{ key: 'x_opencti_stix_ids', value: ['malware--b'] }];
    expect(redirectInputsForUpsert(survivor, inputs, { synchronized: true })).toEqual([
      { key: 'absorbed_entities', value: [entryOf('malware--b')] },
      { key: 'i_redirect_ids', value: ['alias-malware--b'] },
    ]);
    expect(redirectInputsForUpsert(survivor, inputs, {})).toEqual([]);
    expect(redirectInputsForUpsert(survivor, [{ key: 'name', value: ['Y'] }], { synchronized: true })).toEqual([]);
  });

  it('adds the STIX ids of a redirected import to its entry', () => {
    const survivor = malware({ x_opencti_stix_ids: ['malware--a'], absorbed_entities: [entryOf('malware--a')] });
    const inputs = [{ key: 'x_opencti_stix_ids', value: ['malware--a', 'malware--new'] }];
    const [input] = redirectInputsForUpsert(survivor, inputs, { redirectedId: 'malware--a' });
    expect(input).toEqual({ key: 'absorbed_entities', value: [entryOf('malware--a', { stix_ids: ['malware--new'] })] });
  });
});

describe('RFC-OCTI-0013/TST-008 choice of the entity an import lands on', () => {
  it('looks in the whole group, and only in the type outside of a group', () => {
    expect(getExistenceLookupTypes('Malware')).toEqual(expect.arrayContaining(['Malware', 'Tool']));
    expect(getExistenceLookupTypes('Campaign')).toEqual('Campaign');
  });

  it('never mixes two types', () => {
    const tool = { entity_type: 'Tool' };
    const own = { entity_type: 'Malware' };
    expect(keepReceivedTypeFirst('Malware', [tool, own])).toEqual([own]);
    expect(isRedirectedImport('Malware', [tool])).toBe(true);
    expect(isRedirectedImport('Malware', [own])).toBe(false);
    expect(isRedirectedImport('Malware', [])).toBe(false);
  });

  it('prefers the survivor that absorbed the entity, then the one with its STIX id', () => {
    const byAlias = { i_redirect_ids: ['alias-x'] };
    const byStixId = { x_opencti_stix_ids: ['malware--v4'] as never[] };
    const byEntry = { absorbed_entities: [entryOf('malware--x')] };
    expect(selectRedirectTarget<object>('malware--x', 'malware--v4', [byAlias, byStixId, byEntry])).toBe(byEntry);
    expect(selectRedirectTarget<object>('malware--x', 'malware--v4', [byAlias, byStixId])).toBe(byStixId);
    expect(selectRedirectTarget<object>('malware--x', undefined, [byAlias])).toBe(byAlias);
  });

  it('adapts a relation only when its end was absorbed', () => {
    const tool = { entity_type: 'Tool', absorbed_entities: [entryOf('malware--x')] };
    const vulnerability = { entity_type: 'Vulnerability' };
    expect(adaptRelationshipToSurvivors('exploits', tool, vulnerability, { fromId: 'malware--x' })).toEqual('targets');
    expect(adaptRelationshipToSurvivors('exploits', tool, vulnerability, { fromId: 'malware--later' })).toEqual('targets');
    expect(adaptRelationshipToSurvivors('exploits', tool, vulnerability, { fromId: 'tool--x' })).toEqual('exploits');
    expect(adaptRelationshipToSurvivors('targets', tool, vulnerability, { fromId: 'malware--x' })).toEqual('targets');
  });
});
