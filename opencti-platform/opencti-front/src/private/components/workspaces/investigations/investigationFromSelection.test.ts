import { describe, expect, it } from 'vitest';
import {
  hasPostFilteredKey,
  hasUnknownEnds,
  investigationDefaultName,
  investigationEntityIds,
  investigationLinks,
  investigationNameLength,
  isInvestigableSelection,
  knowledgeRelationshipTypes,
} from './investigationFromSelection';

describe('hasUnknownEnds', () => {
  it.each([
    ['a relationship without its ends', { id: 'rel-1', entity_type: 'uses' }, true],
    ['a sighting without its ends', { id: 'sighting-1', entity_type: 'stix-sighting-relationship' }, true],
    ['an element without its type', { id: 'sighting-1' }, true],
    ['a relationship with its ends', { id: 'rel-1', entity_type: 'uses', from: { id: 'malware-1' }, to: { id: 'tool-1' } }, false],
    ['a relationship whose ends the user cannot see', { id: 'rel-1', entity_type: 'uses', from: null, to: null }, false],
    ['an entity', { id: 'malware-1', entity_type: 'Malware' }, false],
  ])('tells whether the ends of %s are to be fetched', (_case, element, expected) => {
    expect(hasUnknownEnds(element, ['uses'])).toBe(expected);
  });
});

describe('investigationEntityIds', () => {
  it('adds the source and target of relationships and sightings, so the graph can draw them', () => {
    expect(investigationEntityIds([
      { id: 'rel-1', from: { id: 'malware-1' }, to: { id: 'attack-pattern-1' } },
      { id: 'sighting-1', from: { id: 'indicator-1' }, to: { id: 'organization-1' } },
    ])).toEqual(['rel-1', 'malware-1', 'attack-pattern-1', 'sighting-1', 'indicator-1', 'organization-1']);
  });

  it('adds the entity of the Knowledge tab', () => {
    expect(investigationEntityIds([{ id: 'tool-1' }], 'intrusion-set-1')).toEqual(['tool-1', 'intrusion-set-1']);
  });

  it('adds each element once', () => {
    expect(investigationEntityIds([
      { id: 'tool-1' },
      { id: 'rel-1', from: { id: 'malware-1' }, to: { id: 'tool-1' } },
    ], 'malware-1')).toEqual(['tool-1', 'rel-1', 'malware-1']);
  });

  it('skips the ends the user may not see', () => {
    expect(investigationEntityIds([{ id: 'rel-1', from: null, to: {} }])).toEqual(['rel-1']);
  });
});

describe('investigationLinks', () => {
  const uses = { id: 'rel-1', entity_type: 'uses', from: { id: 'malware-1', entity_type: 'Malware' }, to: { id: 'tool-1', entity_type: 'Tool' } };

  it('gives the relationships among the elements, each once', () => {
    expect(investigationLinks([{ id: 'malware-1', entity_type: 'Malware' }, uses, uses])).toEqual([{
      id: 'rel-1',
      entity_type: 'uses',
      source: { id: 'malware-1', entity_type: 'Malware' },
      target: { id: 'tool-1', entity_type: 'Tool' },
    }]);
  });

  it('skips the relationships with an end the user may not see', () => {
    expect(investigationLinks([{ ...uses, from: null }, { ...uses, to: {} }])).toEqual([]);
  });
});

describe('isInvestigableSelection', () => {
  const investigableTypes = ['Malware', 'IPv4-Addr', 'uses'];

  it('accepts entities, observables, relationships and sightings', () => {
    expect(isInvestigableSelection(['Malware', 'IPv4-Addr', 'uses', 'stix-sighting-relationship'], investigableTypes)).toBe(true);
    expect(isInvestigableSelection(['Stix-Core-Object', 'stix-core-relationship'], investigableTypes)).toBe(true);
  });

  it('accepts the abstract types Knowledge tabs filter on', () => {
    expect(isInvestigableSelection(['Threat-Actor'], investigableTypes)).toBe(true);
    expect(isInvestigableSelection(['Location', 'Identity', 'Container', 'Case', 'Hashed-Observable'], investigableTypes)).toBe(true);
  });

  it('refuses a selection holding any other type', () => {
    expect(isInvestigableSelection(['Malware', 'Label'], investigableTypes)).toBe(false);
    expect(isInvestigableSelection(['User'], investigableTypes)).toBe(false);
  });
});

describe('investigationNameLength', () => {
  it('counts the characters of a name as the platform does', () => {
    expect(investigationNameLength('APT28')).toBe(5);
    expect(investigationNameLength('🔎')).toBe(1);
    expect(investigationNameLength('❤️')).toBe(1);
    expect(investigationNameLength('🔎 APT28')).toBe(7);
  });
});

describe('investigationDefaultName', () => {
  it('names the investigation after the first element and how many others were selected', () => {
    expect(investigationDefaultName('APT28', 300, '14/12/2026 11:32')).toBe('APT28 +299 (14/12/2026 11:32)');
  });

  it('names it after the only element selected', () => {
    expect(investigationDefaultName('APT28', 1, '14/12/2026 11:32')).toBe('APT28 (14/12/2026 11:32)');
  });
});

describe('hasPostFilteredKey', () => {
  const regardingOf = { key: 'regardingOf', values: [], operator: 'eq', mode: 'and' };
  const entityType = { key: 'entity_type', values: ['Malware'], operator: 'eq', mode: 'or' };

  it('finds the filters of a Knowledge tab Entities view', () => {
    expect(hasPostFilteredKey({ mode: 'and', filters: [entityType, regardingOf], filterGroups: [] })).toBe(true);
  });

  it('finds them in a nested group of the user filters', () => {
    expect(hasPostFilteredKey({
      mode: 'and',
      filters: [entityType],
      filterGroups: [{ mode: 'or', filters: [{ ...regardingOf, key: 'dynamicRegardingOf' }], filterGroups: [] }],
    })).toBe(true);
  });

  it('finds none in other lists', () => {
    expect(hasPostFilteredKey({ mode: 'and', filters: [entityType], filterGroups: [{ mode: 'and', filters: [], filterGroups: [] }] })).toBe(false);
    expect(hasPostFilteredKey(undefined)).toBe(false);
    expect(hasPostFilteredKey(null)).toBe(false);
  });
});

describe('knowledgeRelationshipTypes', () => {
  const regardingOf = (id: string, types?: string[]) => ({
    key: 'regardingOf',
    values: [{ key: 'id', values: [id] }, ...(types ? [{ key: 'relationship_type', values: types }] : [])] as never,
    operator: 'eq',
    mode: 'and',
  });
  const entityType = { key: 'entity_type', values: ['Malware'], operator: 'eq', mode: 'or' };

  it('reads the relationship types of a Knowledge tab Entities view', () => {
    expect(knowledgeRelationshipTypes({ mode: 'and', filters: [entityType, regardingOf('intrusion-set-1', ['uses', 'targets'])], filterGroups: [] }, 'intrusion-set-1'))
      .toEqual(['uses', 'targets']);
  });

  it('reads them in a nested group, and finds every type when the filter names none', () => {
    expect(knowledgeRelationshipTypes({
      mode: 'and',
      filters: [entityType],
      filterGroups: [{ mode: 'and', filters: [regardingOf('intrusion-set-1')], filterGroups: [] }],
    }, 'intrusion-set-1')).toEqual([]);
  });

  it('finds none outside a Knowledge tab, or for another entity', () => {
    const filters = { mode: 'and', filters: [regardingOf('malware-1', ['uses'])], filterGroups: [{ mode: 'and', filters: [entityType], filterGroups: [] }] };
    expect(knowledgeRelationshipTypes(filters, 'intrusion-set-1')).toBeNull();
    expect(knowledgeRelationshipTypes(filters, undefined)).toBeNull();
    expect(knowledgeRelationshipTypes(undefined, 'intrusion-set-1')).toBeNull();
  });
});
