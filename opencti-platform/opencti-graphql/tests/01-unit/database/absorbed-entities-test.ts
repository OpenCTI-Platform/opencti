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
  releaseInputs,
} from '../../../src/database/absorbed-entities';
import { generateAliasesId } from '../../../src/schema/identifier';
import { dropRedirectsOfOwnedIds } from '../../../src/database/engine';
import type { AbsorbedEntity, BasicStoreBase, StoreEntity } from '../../../src/types/store';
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

  it('adds the ids brought by a redirected import to its entry', () => {
    const aliasId = (name: string) => generateAliasesId([name], { entity_type: 'Malware' })[0];
    const entry = entryOf('malware--a', { alias_ids: [aliasId('Known')] });
    const survivor = malware({ x_opencti_stix_ids: ['malware--a'], aliases: ['Known'], absorbed_entities: [entry], i_redirect_ids: [aliasId('Known')] });
    const redirected = { type: 'Malware', ids: ['malware--a'], names: ['X', 'Known', 'New', 'Refused'] };
    const inputs = [
      { key: 'x_opencti_stix_ids', value: ['malware--a', 'malware--new'] },
      { key: 'aliases', value: ['Known', 'New'] },
    ];
    const newIds = ['Known', 'X', 'New'].map(aliasId);
    expect(redirectInputsForUpsert(survivor, inputs, { redirected })).toEqual([
      { key: 'absorbed_entities', value: [{ ...entry, stix_ids: ['malware--new'], alias_ids: newIds }] },
      { key: 'i_redirect_ids', value: newIds },
    ]);
    // Nothing new to learn
    expect(redirectInputsForUpsert(survivor, [], { redirected: { ...redirected, names: ['Known'] } })).toEqual([]);
    // Recognized by another of its ids than the key
    const byAlias = { ...redirected, ids: ['malware--other', aliasId('Known')] };
    expect(redirectInputsForUpsert(survivor, inputs, { redirected: byAlias })).toHaveLength(2);
    expect(redirectInputsForUpsert(survivor, inputs, { redirected: { ...redirected, ids: ['malware--other'] } })).toEqual([]);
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

  it('gives an id to the entity it is the standard id of, before a survivor', () => {
    const hit = (internal_id: string, standard_id: string, entity_type: string, ids: Record<string, string[]> = {}) => (
      { internal_id, standard_id, entity_type, ...ids } as unknown as BasicStoreBase
    );
    const own = hit('1', 'malware--x', 'Malware');
    const survivor = hit('2', 'tool--x', 'Tool', { x_opencti_stix_ids: ['malware--x', 'malware--v4'] });
    expect(dropRedirectsOfOwnedIds(['malware--x'], [survivor, own])).toEqual([own]);
    expect(dropRedirectsOfOwnedIds(['malware--x', 'other'], [survivor, own])).toEqual([own]);
    // Loaded with the base data only: the ids it matched are unknown
    expect(dropRedirectsOfOwnedIds(['malware--x'], [hit('2', 'tool--x', 'Tool'), own])).toEqual([own]);
    expect(dropRedirectsOfOwnedIds(['malware--x', 'other'], [hit('2', 'tool--x', 'Tool'), own])).toHaveLength(2);
    // Requested by another id too, or nothing else has the id
    expect(dropRedirectsOfOwnedIds(['malware--x', 'tool--x'], [survivor, own])).toHaveLength(2);
    expect(dropRedirectsOfOwnedIds(['malware--x', 'malware--v4'], [survivor, own])).toHaveLength(2);
    expect(dropRedirectsOfOwnedIds(['malware--x'], [survivor])).toEqual([survivor]);
    // A duplicate of the same type stays one
    expect(dropRedirectsOfOwnedIds(['malware--x'], [hit('3', 'malware--y', 'Malware', { x_opencti_stix_ids: ['malware--x'] }), own])).toHaveLength(2);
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

describe('RFC-OCTI-0013/TST-009 releaseInputs', () => {
  const entry = (id: string, stix_ids: string[], alias_ids: string[]) => ({ id, entity_type: 'Malware', name: id, stix_ids, alias_ids, user_id: 'user', date: '2026-12-22T00:00:00.000Z' });
  const first = entry('malware--1', ['malware--shared', 'malware--own'], ['alias-shared', 'alias-own']);
  const second = entry('malware--2', ['malware--shared'], ['alias-shared']);
  const survivor = {
    absorbed_entities: [first, second],
    x_opencti_stix_ids: ['tool--other', 'malware--1', 'malware--shared', 'malware--own', 'malware--2'] as any,
    i_redirect_ids: ['alias-shared', 'alias-own'],
  };

  it('releases the ids of the entry, except those another entry has too', () => {
    expect(releaseInputs(survivor, 'malware--1')).toEqual([
      { key: 'x_opencti_stix_ids', value: ['tool--other', 'malware--shared', 'malware--2'] },
      { key: 'absorbed_entities', value: [second] },
      { key: 'i_redirect_ids', value: ['alias-shared'] },
    ]);
  });

  it('has nothing to release for an entity that is not redirected here', () => {
    expect(releaseInputs(survivor, 'malware--3')).toBeUndefined();
    expect(releaseInputs({}, 'malware--1')).toBeUndefined();
  });
});
