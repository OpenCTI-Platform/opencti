import { describe, expect, it } from 'vitest';
import {
  applyFrequencyFilter,
  clampFrequency,
  DEFAULT_MATRIX_FILTERS,
  filterScoringLinks,
  getMatrixFilterOptions,
  hasActiveMatrixFilters,
  type InvestigationMatrixFilters,
  linkedEntityLabels,
} from './matrixFilters';
import type { TechniqueUsage } from './matrixTypes';
import { getScoringLinks, scoreLinks } from './ttpAnalyser';
import { NO_AUTHOR_ID, NO_MARKING_ID, type ObjectToParse } from '../../../../../components/graph/utils/useGraphParser';

interface Extra {
  objectMarking?: { id: string; definition: string }[];
  createdBy?: { id: string; name: string };
  start_time?: string;
  created_at?: string;
}

const TLP_RED = { id: 'tlp-red', definition: 'TLP:RED' };
const TLP_CLEAR = { id: 'tlp-clear', definition: 'TLP:CLEAR' };
const ACME = { id: 'acme', name: 'ACME' };
const BETA = { id: 'beta', name: 'Beta' };

const ap = (id: string) => (
  { id, entity_type: 'Attack-Pattern', name: id, parent_types: [] } as unknown as ObjectToParse
);

const entity = (id: string, entity_type: string, extra: Extra = {}) => (
  { id, entity_type, name: id, parent_types: [], ...extra } as unknown as ObjectToParse
);

const rel = (id: string, relationship_type: string, fromId: string, toId: string, extra: Extra = {}) => ({
  id,
  entity_type: relationship_type === 'object' ? 'stix-ref-relationship' : 'stix-core-relationship',
  relationship_type,
  parent_types: ['basic-relationship'],
  from: { id: fromId },
  to: { id: toId },
  ...extra,
}) as unknown as ObjectToParse;

const filters = (patch: Partial<InvestigationMatrixFilters>): InvestigationMatrixFilters => ({
  ...DEFAULT_MATRIX_FILTERS,
  ...patch,
});

// The relationships whose scoring links the filters keep, each once.
const keptIds = (objects: ObjectToParse[], matrixFilters: InvestigationMatrixFilters) => [
  ...new Set(filterScoringLinks(getScoringLinks(objects), matrixFilters).map(({ relationship }) => relationship.id)),
];

const scoresOf = (objects: ObjectToParse[], matrixFilters = DEFAULT_MATRIX_FILTERS) => {
  return scoreLinks(filterScoringLinks(getScoringLinks(objects), matrixFilters));
};

// One attack pattern scored twice: used by an intrusion set, held by a report.
const AP1 = ap('ap1');
const INTRUSION_SET = entity('is-a', 'Intrusion-Set', { objectMarking: [TLP_CLEAR], createdBy: ACME });
const REPORT = entity('report', 'Report', { objectMarking: [TLP_CLEAR], createdBy: BETA, created_at: '2024-06-01T00:00:00.000Z' });
const USES = rel('uses-1', 'uses', 'is-a', 'ap1', { objectMarking: [TLP_CLEAR], createdBy: ACME, start_time: '2024-01-10T00:00:00.000Z' });
// A contains link carries only its created_at: no marking, no author, no other date.
const CONTAINS = rel('contains-1', 'object', 'report', 'ap1', { created_at: '2024-06-01T00:00:00.000Z' });
const OBJECTS = [AP1, INTRUSION_SET, REPORT, USES, CONTAINS];

describe('filterScoringLinks', () => {
  it('keeps every link with the default filters', () => {
    const links = getScoringLinks(OBJECTS);
    expect(filterScoringLinks(links, DEFAULT_MATRIX_FILTERS)).toBe(links);
  });

  it('drops the links of a disabled relationship type, contains included', () => {
    expect(scoresOf(OBJECTS).get('ap1')?.score).toBe(2);
    const noContains = filters({ disabledRelationshipTypes: ['object'] });
    expect(keptIds(OBJECTS, noContains)).toEqual(['uses-1']);
    expect(scoresOf(OBJECTS, noContains).get('ap1')?.score).toBe(1);
  });

  it('drops the links to a disabled linked entity type', () => {
    const noIntrusionSet = filters({ disabledEntityTypes: ['Intrusion-Set'] });
    expect(keptIds(OBJECTS, noIntrusionSet)).toEqual(['contains-1']);
    expect(scoresOf(OBJECTS, noIntrusionSet).get('ap1')?.linkedEntities.map(({ id }) => id)).toEqual(['report']);
  });

  it('drops a link marked with a disabled marking, on the link or on its linked entity', () => {
    const redLink = rel('uses-red', 'uses', 'is-a', 'ap1', { objectMarking: [TLP_RED] });
    const redEntity = entity('tool-red', 'Tool', { objectMarking: [TLP_RED] });
    const toRedEntity = rel('uses-tool', 'uses', 'ap1', 'tool-red', { objectMarking: [TLP_CLEAR] });
    const objects = [AP1, INTRUSION_SET, redEntity, USES, redLink, toRedEntity];
    expect(keptIds(objects, filters({ disabledMarkings: ['tlp-red'] }))).toEqual(['uses-1']);
  });

  it('never filters on the markings or the author of the attack pattern', () => {
    const markedAp = entity('ap-red', 'Attack-Pattern', { objectMarking: [TLP_RED], createdBy: BETA });
    const objects = [markedAp, INTRUSION_SET, rel('uses-2', 'uses', 'is-a', 'ap-red', { objectMarking: [TLP_CLEAR], createdBy: ACME })];
    expect(keptIds(objects, filters({ disabledMarkings: ['tlp-red'], disabledCreators: ['beta'] }))).toEqual(['uses-2']);
  });

  it('drops a link whose author, or whose linked entity author, is disabled', () => {
    const byBeta = rel('uses-beta', 'uses', 'is-a', 'ap1', { objectMarking: [TLP_CLEAR], createdBy: BETA });
    const objects = [AP1, INTRUSION_SET, USES, byBeta];
    expect(keptIds(objects, filters({ disabledCreators: ['beta'] }))).toEqual(['uses-1']);
    // ACME wrote the intrusion set: both links to it go.
    expect(keptIds(objects, filters({ disabledCreators: ['acme'] }))).toEqual([]);
  });

  it('gives a contains link the markings and author of its container', () => {
    expect(keptIds(OBJECTS, filters({ disabledCreators: ['beta'] }))).toEqual(['uses-1']);
    const redReport = entity('report', 'Report', { objectMarking: [TLP_RED], createdBy: BETA });
    const objects = [AP1, INTRUSION_SET, redReport, USES, CONTAINS];
    expect(keptIds(objects, filters({ disabledMarkings: ['tlp-red'] }))).toEqual(['uses-1']);
  });

  it('puts a link without marking or author under None', () => {
    // A contains link from a container with no marking and no author.
    const bareReport = entity('report', 'Report');
    const objects = [AP1, INTRUSION_SET, bareReport, USES, CONTAINS];
    expect(keptIds(objects, filters({ disabledMarkings: [NO_MARKING_ID] }))).toEqual(['uses-1']);
    expect(keptIds(objects, filters({ disabledCreators: [NO_AUTHOR_ID] }))).toEqual(['uses-1']);
    // The intrusion set link and its entity are marked and authored: "None" leaves them alone.
    expect(scoresOf(objects, filters({ disabledMarkings: [NO_MARKING_ID] })).get('ap1')?.score).toBe(1);
  });

  it('drops the links dated outside the time range, a contains link dated by its created_at', () => {
    const beforeJune = filters({ timeRange: ['2024-01-01T00:00:00.000Z', '2024-02-01T00:00:00.000Z'] });
    expect(keptIds(OBJECTS, beforeJune)).toEqual(['uses-1']);
    const june = filters({ timeRange: ['2024-05-01T00:00:00.000Z', '2024-07-01T00:00:00.000Z'] });
    expect(keptIds(OBJECTS, june)).toEqual(['contains-1']);
  });

  it('keeps an undated link under a time range', () => {
    const undated = rel('uses-undated', 'uses', 'is-a', 'ap1', { objectMarking: [TLP_CLEAR], createdBy: ACME });
    const objects = [AP1, INTRUSION_SET, undated];
    const january = filters({ timeRange: ['2024-01-01T00:00:00.000Z', '2024-02-01T00:00:00.000Z'] });
    expect(keptIds(objects, january)).toEqual(['uses-undated']);
    expect(scoresOf(objects, january).get('ap1')?.score).toBe(1);
  });

  it('scores nothing once every link is filtered out', () => {
    const everything = filters({
      disabledEntityTypes: ['Intrusion-Set', 'Report'],
      disabledRelationshipTypes: ['uses', 'indicates', 'object'],
      disabledMarkings: ['tlp-clear', NO_MARKING_ID],
      disabledCreators: ['acme', 'beta', NO_AUTHOR_ID],
      timeRange: ['2030-01-01T00:00:00.000Z', '2030-02-01T00:00:00.000Z'],
    });
    expect(keptIds(OBJECTS, everything)).toEqual([]);
    expect(scoresOf(OBJECTS, everything).size).toBe(0);
  });

  it('drops a uses between two attack patterns as soon as one of its two links is dropped', () => {
    const redAp = entity('ap-red', 'Attack-Pattern', { objectMarking: [TLP_RED] });
    const objects = [AP1, redAp, rel('ap-uses-ap', 'uses', 'ap1', 'ap-red', { objectMarking: [TLP_CLEAR] })];
    expect(scoresOf(objects).size).toBe(2);
    expect(keptIds(objects, filters({ disabledMarkings: ['tlp-red'] }))).toEqual([]);
  });

  it('counts only the picked linked entities', () => {
    const onlyReport = filters({ linkedEntityIds: ['report'] });
    expect(keptIds(OBJECTS, onlyReport)).toEqual(['contains-1']);
    expect(scoresOf(OBJECTS, onlyReport).get('ap1')?.linkedEntities.map(({ id }) => id)).toEqual(['report']);
    expect(keptIds(OBJECTS, filters({ linkedEntityIds: ['report', 'is-a'] }))).toEqual(['uses-1', 'contains-1']);
  });

  it('counts every linked entity with none picked', () => {
    const links = getScoringLinks(OBJECTS);
    expect(filterScoringLinks(links, filters({ linkedEntityIds: [] }))).toBe(links);
  });

  it('ignores picked ids no longer linked, and keeps everything when none of them is', () => {
    expect(keptIds(OBJECTS, filters({ linkedEntityIds: ['gone'] }))).toEqual(['uses-1', 'contains-1']);
    expect(keptIds(OBJECTS, filters({ linkedEntityIds: ['gone', 'report'] }))).toEqual(['contains-1']);
  });

  it('ignores a picked attack pattern, which is not a linked entity option', () => {
    const ap2 = ap('ap2');
    const objects = [AP1, ap2, INTRUSION_SET, USES, rel('ap-uses-ap', 'uses', 'ap1', 'ap2')];
    expect(keptIds(objects, filters({ linkedEntityIds: ['ap2'] }))).toEqual(['uses-1', 'ap-uses-ap']);
    // A picked intrusion set drops the uses between the two attack patterns: neither end is picked.
    expect(keptIds(objects, filters({ linkedEntityIds: ['ap2', 'is-a'] }))).toEqual(['uses-1']);
  });
});

describe('hasActiveMatrixFilters', () => {
  it('is false for the defaults and true as soon as one filter is set', () => {
    expect(hasActiveMatrixFilters(DEFAULT_MATRIX_FILTERS)).toBe(false);
    expect(hasActiveMatrixFilters(filters({ disabledEntityTypes: ['Report'] }))).toBe(true);
    expect(hasActiveMatrixFilters(filters({ disabledRelationshipTypes: ['uses'] }))).toBe(true);
    expect(hasActiveMatrixFilters(filters({ disabledMarkings: ['tlp-red'] }))).toBe(true);
    expect(hasActiveMatrixFilters(filters({ disabledCreators: ['acme'] }))).toBe(true);
    expect(hasActiveMatrixFilters(filters({ timeRange: ['2024-01-01T00:00:00.000Z', '2024-02-01T00:00:00.000Z'] }))).toBe(true);
    expect(hasActiveMatrixFilters(filters({ linkedEntityIds: ['report'] }))).toBe(true);
    expect(hasActiveMatrixFilters(filters({ minFrequency: 2 }))).toBe(true);
  });
});

describe('applyFrequencyFilter', () => {
  const usageOf = (scores: Record<string, number>) => new Map<string, TechniqueUsage>(
    Object.entries(scores).map(([attackPatternId, score]) => [attackPatternId, { attackPatternId, score, linkedEntities: [] }]),
  );
  const USAGE = usageOf({ two: 2, three: 3, four: 4 });

  it('keeps the techniques linked to the minimum or more, and drops the others', () => {
    expect([...applyFrequencyFilter(USAGE, 3).keys()]).toEqual(['three', 'four']);
  });

  it('keeps every technique without a minimum', () => {
    expect(applyFrequencyFilter(USAGE, undefined)).toBe(USAGE);
  });
});

describe('clampFrequency', () => {
  it('sets a value below 1 to 1, and a value above the maximum to the maximum', () => {
    expect(clampFrequency('0', 5)).toBe(1);
    expect(clampFrequency('-2', 5)).toBe(1);
    expect(clampFrequency('99', 5)).toBe(5);
    expect(clampFrequency(7, 5)).toBe(5);
  });

  it('rounds a decimal to the nearest integer', () => {
    expect(clampFrequency('2.6', 5)).toBe(3);
    expect(clampFrequency(2.4, 5)).toBe(2);
  });

  it('gives nothing for an empty or non-numeric value', () => {
    expect(clampFrequency('', 5)).toBeUndefined();
    expect(clampFrequency(' ', 5)).toBeUndefined();
    expect(clampFrequency('abc', 5)).toBeUndefined();
    expect(clampFrequency(undefined, 5)).toBeUndefined();
  });

  it('keeps an in-range value', () => {
    expect(clampFrequency('3', 5)).toBe(3);
  });
});

describe('linkedEntityLabels', () => {
  const typeLabel = (entityType: string) => `T:${entityType}`;

  it('labels an entity by its name alone while no other linked entity bears it', () => {
    const labels = linkedEntityLabels([
      { id: 'is-a', name: 'APT A', entity_type: 'Intrusion-Set' },
      { id: 'mal', name: 'Emotet', entity_type: 'Malware' },
    ], typeLabel);
    expect([...labels]).toEqual([['is-a', 'APT A'], ['mal', 'Emotet']]);
  });

  it('adds the type to a shared name, and a number when the type is shared too: no two labels the same', () => {
    const labels = linkedEntityLabels([
      { id: 'is-1', name: 'APT28', entity_type: 'Intrusion-Set' },
      { id: 'is-2', name: 'APT28', entity_type: 'Intrusion-Set' },
      { id: 'ta', name: 'APT28', entity_type: 'Threat-Actor-Group' },
      // A name that already reads as a disambiguated label.
      { id: 'odd', name: 'APT28 (T:Intrusion-Set)', entity_type: 'Report' },
    ], typeLabel);
    expect([...labels]).toEqual([
      ['is-1', 'APT28 (T:Intrusion-Set)'],
      ['is-2', 'APT28 (T:Intrusion-Set) (2)'],
      ['ta', 'APT28 (T:Threat-Actor-Group)'],
      ['odd', 'APT28 (T:Intrusion-Set) (3)'],
    ]);
    expect(new Set(labels.values()).size).toBe(4);
  });
});

describe('getMatrixFilterOptions', () => {
  it('lists only the types, markings and authors found on scoring links', () => {
    const indicator = entity('ind', 'Indicator', { objectMarking: [TLP_RED], createdBy: ACME });
    // Not a scoring link: its marking, author and entity type stay out of the options.
    const malware = entity('malware', 'Malware', { objectMarking: [{ id: 'pap', definition: 'PAP:RED' }], createdBy: { id: 'gamma', name: 'Gamma' } });
    const objects = [
      AP1,
      INTRUSION_SET,
      REPORT,
      indicator,
      malware,
      CONTAINS,
      USES,
      rel('ind-1', 'indicates', 'ind', 'ap1', { objectMarking: [TLP_RED], createdBy: ACME, start_time: '2024-03-01T00:00:00.000Z' }),
      rel('related', 'related-to', 'malware', 'ap1', { objectMarking: [{ id: 'pap', definition: 'PAP:RED' }] }),
    ];
    const options = getMatrixFilterOptions(getScoringLinks(objects), 'None');
    expect(options.entityTypes).toEqual(['Indicator', 'Intrusion-Set', 'Report']);
    expect(options.relationshipTypes).toEqual(['uses', 'indicates', 'object']);
    expect(options.markings).toEqual([TLP_CLEAR, TLP_RED]);
    expect(options.authors).toEqual([ACME, BETA]);
    expect(options.datedLinks.map(({ defaultDate }) => defaultDate.toISOString())).toEqual([
      '2024-06-01T00:00:00.000Z',
      '2024-01-10T00:00:00.000Z',
      '2024-03-01T00:00:00.000Z',
    ]);
    expect(options.datedLinks[0].parent_types).toEqual(['basic-relationship']);
  });

  it('keeps the first occurrence of each marking, author and relationship, in order', () => {
    const ap2 = ap('ap2');
    // The same marking and author ids come back with other labels on later links: the first wins.
    const objects = [
      AP1,
      ap2,
      INTRUSION_SET,
      rel('first', 'uses', 'is-a', 'ap1', { objectMarking: [TLP_CLEAR], createdBy: ACME, start_time: '2024-03-01T00:00:00.000Z' }),
      // Scores both ends, so it gives two links but one dated entry.
      rel('ap-uses-ap', 'uses', 'ap1', 'ap2', { objectMarking: [{ id: 'tlp-clear', definition: 'Renamed' }], createdBy: { id: 'acme', name: 'Renamed' }, start_time: '2024-01-01T00:00:00.000Z' }),
      rel('last', 'uses', 'is-a', 'ap2', { objectMarking: [TLP_CLEAR], createdBy: ACME, start_time: '2024-02-01T00:00:00.000Z' }),
    ];
    const options = getMatrixFilterOptions(getScoringLinks(objects), 'None');
    expect(options.markings).toEqual([{ id: NO_MARKING_ID, definition: 'None' }, TLP_CLEAR]);
    expect(options.authors).toEqual([ACME, { id: NO_AUTHOR_ID, name: 'None' }]);
    expect(options.datedLinks.map(({ defaultDate }) => defaultDate.toISOString())).toEqual([
      '2024-03-01T00:00:00.000Z',
      '2024-01-01T00:00:00.000Z',
      '2024-02-01T00:00:00.000Z',
    ]);
  });

  it('lists each linked entity once, sorted by entity type then name, attack patterns left out', () => {
    const malware = entity('malware', 'Malware');
    const apt = { ...entity('is-z', 'Intrusion-Set'), name: 'APT Z' } as ObjectToParse;
    const ap2 = ap('ap2');
    const objects = [
      AP1,
      ap2,
      INTRUSION_SET,
      apt,
      REPORT,
      malware,
      USES,
      CONTAINS,
      rel('uses-z', 'uses', 'is-z', 'ap1'),
      rel('uses-again', 'uses', 'is-a', 'ap2'),
      rel('uses-malware', 'uses', 'malware', 'ap2'),
      // Each attack pattern is the linked entity of the other here: neither is offered.
      rel('ap-uses-ap', 'uses', 'ap1', 'ap2'),
    ];
    expect(getMatrixFilterOptions(getScoringLinks(objects), 'None').linkedEntities).toEqual([
      { id: 'is-z', name: 'APT Z', entity_type: 'Intrusion-Set' },
      { id: 'is-a', name: 'is-a', entity_type: 'Intrusion-Set' },
      { id: 'malware', name: 'malware', entity_type: 'Malware' },
      { id: 'report', name: 'report', entity_type: 'Report' },
    ]);
  });

  it('sorts the linked entities by the translated label of their type, then by name', () => {
    const objects = [
      AP1,
      INTRUSION_SET,
      entity('malware', 'Malware'),
      entity('report', 'Report'),
      USES,
      CONTAINS,
      rel('uses-malware', 'uses', 'malware', 'ap1'),
    ];
    // As in French: "Rapport", "Logiciel malveillant", "Mode opératoire".
    const labels: Record<string, string> = { 'Intrusion-Set': 'Mode opératoire', Malware: 'Logiciel malveillant', Report: 'Rapport' };
    const options = getMatrixFilterOptions(getScoringLinks(objects), 'Aucun', (type) => labels[type]);
    expect(options.linkedEntities.map(({ entity_type }) => entity_type)).toEqual(['Malware', 'Intrusion-Set', 'Report']);
  });

  it('labels the None entries with the given label', () => {
    const objects = [AP1, entity('report', 'Report'), CONTAINS];
    const options = getMatrixFilterOptions(getScoringLinks(objects), 'Aucun');
    expect(options.relationshipTypes).toEqual(['object']);
    expect(options.markings).toEqual([{ id: NO_MARKING_ID, definition: 'Aucun' }]);
    expect(options.authors).toEqual([{ id: NO_AUTHOR_ID, name: 'Aucun' }]);
  });

  it('lists nothing without scoring links', () => {
    expect(getMatrixFilterOptions(getScoringLinks([AP1, INTRUSION_SET]), 'None')).toEqual({
      entityTypes: [],
      relationshipTypes: [],
      markings: [],
      authors: [],
      linkedEntities: [],
      datedLinks: [],
    });
  });
});
