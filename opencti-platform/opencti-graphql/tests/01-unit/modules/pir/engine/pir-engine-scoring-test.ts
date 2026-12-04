import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FilterOperator } from '../../../../../src/generated/graphql';
import { STIX_EXT_OCTI } from '../../../../../src/types/stix-2-1-extensions';
import { testContext } from '../../../../utils/testQuery';
import * as cache from '../../../../../src/database/cache';
import * as middlewareLoader from '../../../../../src/database/middleware-loader';
import { evaluateScoringRules, scoringPathExpansions } from '../../../../../src/modules/pir/engine/pir-engine-scoring';
import { scoringCriteriaToRecheck } from '../../../../../src/modules/pir/engine/pir-engine-rules';
import { isSameExplanation, toExplanation } from '../../../../../src/modules/pir/engine/pir-engine';
import type { BatchElement } from '../../../../../src/modules/pir/engine/pir-engine-types';
import type { ParsedPirCriterion, ParsedPirScoringRule } from '../../../../../src/modules/pir/pir-types';
import type { BasicStoreRelation } from '../../../../../src/types/store';
import {
  buildCriterion,
  buildEntityStix,
  buildFilterGroup,
  buildPir,
  buildRelationshipStix,
  buildRule,
  type FixtureElement,
  INTRUSION_SET,
  MALWARE,
  SECTOR,
} from './pir-engine-fixtures';

// The custom field testers are read from the cache, not available in unit tests: no custom field is defined.
vi.mock('../../../../../src/modules/customField/custom-field-stix-utils', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../../src/modules/customField/custom-field-stix-utils')>(),
  getCustomFieldsStixFilterTesters: async () => ({}),
}));

const FINANCIAL_GAIN: ParsedPirScoringRule = {
  id: 'rule-financial-gain',
  points: 2,
  applies_to_type: null,
  condition: { kind: 'property', filters: buildFilterGroup('primary_motivation', ['financial-gain']) },
};
const HIGH_CONFIDENCE: ParsedPirScoringRule = {
  id: 'rule-high-confidence',
  points: 1,
  applies_to_type: null,
  condition: { kind: 'property', filters: buildFilterGroup('confidence', ['80'], FilterOperator.Gte) },
};
// A label, as the resolved-filters cache holds it (STIX, keyed by internal id).
const LABEL_ID = 'label-internal-id';
const LABEL_STIX = {
  id: 'label--5a91274b-6c2c-4fba-b4db-8d5f2f416f06',
  type: 'label',
  value: 'financially-motivated',
  extensions: { [STIX_EXT_OCTI]: { id: LABEL_ID, type: 'Label' } },
};
const LABELLED: ParsedPirScoringRule = {
  id: 'rule-labelled',
  points: 1,
  applies_to_type: null,
  condition: { kind: 'property', filters: buildFilterGroup('objectLabel', [LABEL_ID]) },
};
const TARGETS_SECTOR: ParsedPirScoringRule = {
  id: 'rule-targets-sector',
  points: 3,
  applies_to_type: null,
  condition: { kind: 'link', relationship_type: 'targets', direction: 'either', target_ids: [SECTOR.id] },
};
const IS_ONLY_TARGETS_SECTOR: ParsedPirScoringRule = {
  ...TARGETS_SECTOR,
  id: 'rule-is-only',
  applies_to_type: 'Intrusion-Set',
};
const USES_MALWARE_TARGETING_SECTOR: ParsedPirScoringRule = {
  id: 'rule-path',
  points: 1,
  applies_to_type: null,
  condition: {
    kind: 'path',
    relationship_type: 'uses',
    direction: 'from',
    intermediate_type: 'Malware',
    second_relationship_type: 'targets',
    target_ids: [SECTOR.id],
  },
};

/**
 * Build a criterion over intrusion sets and malware holding some scoring rules.
 *
 * @param scoringRules The scoring rules.
 * @returns The criterion.
 */
const criterionWith = (scoringRules: ParsedPirScoringRule[]): ParsedPirCriterion => ({
  ...buildCriterion('criterion-1', 'or', ['Intrusion-Set', 'Malware'], [
    buildRule('relationship', buildFilterGroup('entity_type', ['uses']), 'from'),
  ]),
  scoring_rules: scoringRules,
});

/**
 * Build a stored relationship, as listed with its base data.
 *
 * @param id The internal id.
 * @param relationshipType The relationship type.
 * @param from The source.
 * @param to The target.
 * @returns The relationship.
 */
const storedRelation = (id: string, relationshipType: string, from: FixtureElement, to: FixtureElement) => ({
  id,
  internal_id: id,
  entity_type: relationshipType,
  relationship_type: relationshipType,
  fromId: from.id,
  fromType: from.type,
  toId: to.id,
  toType: to.type,
} as unknown as BasicStoreRelation);

/**
 * Answer fullRelationsList from a list of stored relationships, applying the type, ids and types arguments.
 *
 * @param relations The stored relationships.
 */
const mockRelations = (relations: BasicStoreRelation[]) => {
  const asList = (value: string | string[] | undefined) => (value === undefined ? undefined : [value].flat());
  return vi.spyOn(middlewareLoader, 'fullRelationsList').mockImplementation(async (_context, _user, type, args = {}) => {
    const types = asList(type as string | string[]);
    const fromIds = asList(args.fromId);
    const toIds = asList(args.toId);
    return relations.filter((relation) => (!types || types.includes(relation.entity_type))
      && (!fromIds || fromIds.includes(relation.fromId))
      && (!toIds || toIds.includes(relation.toId))
      && (!args.fromTypes || args.fromTypes.includes(relation.fromType))
      && (!args.toTypes || args.toTypes.includes(relation.toType))) as never;
  });
};

beforeEach(() => {
  // The caches are not available in unit tests: no resolved filter, settings without platform organization.
  vi.spyOn(cache, 'getEntitiesMapFromCache').mockResolvedValue(new Map() as never);
  vi.spyOn(cache, 'getEntityFromCache').mockResolvedValue({} as never);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('evaluateScoringRules', () => {
  it('applies a property rule to a STIX payload with the property', async () => {
    const listSpy = vi.spyOn(middlewareLoader, 'fullEntitiesList');
    const criterion = criterionWith([HIGH_CONFIDENCE]);
    const candidates = [
      { id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type, stix: buildEntityStix(INTRUSION_SET, { confidence: 90 }) },
      { id: MALWARE.id, entity_type: MALWARE.type, stix: buildEntityStix(MALWARE, { confidence: 10 }) },
    ];

    const applied = await evaluateScoringRules(testContext, criterion, candidates);

    expect(applied.get(INTRUSION_SET.id)).toEqual([HIGH_CONFIDENCE.id]);
    expect(applied.get(MALWARE.id)).toEqual([]);
    expect(listSpy).not.toHaveBeenCalled();
  });

  it('asks Elasticsearch for a property without STIX tester, primary_motivation, even with a payload', async () => {
    const listSpy = vi.spyOn(middlewareLoader, 'fullEntitiesList')
      .mockResolvedValue([{ internal_id: INTRUSION_SET.id }] as never);
    const criterion = criterionWith([FINANCIAL_GAIN]);
    const candidates = [
      { id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type, stix: buildEntityStix(INTRUSION_SET, { primary_motivation: 'financial-gain' }) },
      { id: MALWARE.id, entity_type: MALWARE.type },
    ];

    const applied = await evaluateScoringRules(testContext, criterion, candidates);

    expect(applied.get(INTRUSION_SET.id)).toEqual([FINANCIAL_GAIN.id]);
    expect(applied.get(MALWARE.id)).toEqual([]);
    // One query for all the candidates.
    expect(listSpy).toHaveBeenCalledTimes(1);
    expect(listSpy.mock.calls[0][3]).toMatchObject({ ids: [INTRUSION_SET.id, MALWARE.id], filters: buildFilterGroup('primary_motivation', ['financial-gain']) });
  });

  it('applies a label property rule from the payload once the resolved-filters cache holds the label', async () => {
    const listSpy = vi.spyOn(middlewareLoader, 'fullEntitiesList');
    vi.spyOn(cache, 'getEntitiesMapFromCache').mockResolvedValue(new Map([[LABEL_ID, LABEL_STIX]]) as never);
    const criterion = criterionWith([LABELLED]);
    const candidates = [
      { id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type, stix: buildEntityStix(INTRUSION_SET, { labels: ['financially-motivated'] }) },
      { id: MALWARE.id, entity_type: MALWARE.type, stix: buildEntityStix(MALWARE, { labels: ['other'] }) },
    ];

    const applied = await evaluateScoringRules(testContext, criterion, candidates);

    expect(applied.get(INTRUSION_SET.id)).toEqual([LABELLED.id]);
    expect(applied.get(MALWARE.id)).toEqual([]);
    expect(listSpy).not.toHaveBeenCalled();
  });

  it('asks Elasticsearch for a label property rule when the label is missing from the resolved-filters cache', async () => {
    const listSpy = vi.spyOn(middlewareLoader, 'fullEntitiesList')
      .mockResolvedValue([{ internal_id: INTRUSION_SET.id }] as never);
    const criterion = criterionWith([LABELLED]);
    const candidates = [
      { id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type, stix: buildEntityStix(INTRUSION_SET, { labels: ['financially-motivated'] }) },
    ];

    const applied = await evaluateScoringRules(testContext, criterion, candidates);

    expect(applied.get(INTRUSION_SET.id)).toEqual([LABELLED.id]);
    expect(listSpy).toHaveBeenCalledTimes(1);
  });

  it('applies a link rule in either direction whether the entity is the source or the target', async () => {
    // The intrusion set targets the sector; the sector "targets" the malware (direction to).
    mockRelations([
      storedRelation('r1', 'targets', INTRUSION_SET, SECTOR),
      storedRelation('r2', 'targets', SECTOR, MALWARE),
    ]);
    const criterion = criterionWith([TARGETS_SECTOR]);

    const applied = await evaluateScoringRules(testContext, criterion, [
      { id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type },
      { id: MALWARE.id, entity_type: MALWARE.type },
    ]);

    expect(applied.get(INTRUSION_SET.id)).toEqual([TARGETS_SECTOR.id]);
    expect(applied.get(MALWARE.id)).toEqual([TARGETS_SECTOR.id]);
  });

  it('never applies a rule for intrusion sets to a malware', async () => {
    const relationsSpy = mockRelations([storedRelation('r2', 'targets', MALWARE, SECTOR)]);
    const criterion = criterionWith([IS_ONLY_TARGETS_SECTOR]);

    const applied = await evaluateScoringRules(testContext, criterion, [{ id: MALWARE.id, entity_type: MALWARE.type }]);

    expect(applied.get(MALWARE.id)).toEqual([]);
    expect(relationsSpy).not.toHaveBeenCalled();
  });

  it('counts a rule once when two relationships match', async () => {
    mockRelations([
      storedRelation('r1', 'targets', INTRUSION_SET, SECTOR),
      storedRelation('r3', 'targets', INTRUSION_SET, SECTOR),
    ]);
    const criterion = criterionWith([TARGETS_SECTOR]);

    const applied = await evaluateScoringRules(testContext, criterion, [{ id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type }]);

    expect(applied.get(INTRUSION_SET.id)).toEqual([TARGETS_SECTOR.id]);
  });

  it('applies a path rule through an intermediate entity of the type linked to a target', async () => {
    const otherMalware: FixtureElement = { id: 'other-malware-id', type: 'Malware', standardId: 'malware--x' };
    const otherIntrusionSet: FixtureElement = { id: 'other-is-id', type: 'Intrusion-Set', standardId: 'intrusion-set--x' };
    mockRelations([
      storedRelation('r1', 'uses', INTRUSION_SET, MALWARE),
      storedRelation('r2', 'targets', MALWARE, SECTOR),
      storedRelation('r3', 'uses', otherIntrusionSet, otherMalware),
    ]);
    const criterion = criterionWith([USES_MALWARE_TARGETING_SECTOR]);

    const applied = await evaluateScoringRules(testContext, criterion, [
      { id: INTRUSION_SET.id, entity_type: INTRUSION_SET.type },
      { id: otherIntrusionSet.id, entity_type: otherIntrusionSet.type },
    ]);

    expect(applied.get(INTRUSION_SET.id)).toEqual([USES_MALWARE_TARGETING_SECTOR.id]);
    expect(applied.get(otherIntrusionSet.id)).toEqual([]);
  });
});

describe('explanations carry the applied scoring rules', () => {
  it('a scoring change alone makes a different explanation', () => {
    const current = toExplanation('criterion-1', [{ elementId: 'r1' }]);
    const scored = toExplanation('criterion-1', [{ elementId: 'r1' }], [TARGETS_SECTOR.id]);

    expect(scored.scoring_rule_ids).toEqual([TARGETS_SECTOR.id]);
    expect(isSameExplanation(scored, current)).toBe(false);
    expect(isSameExplanation(scored, { ...current, scoring_rule_ids: [TARGETS_SECTOR.id] })).toBe(true);
    // Explanations stored before scoring rules existed have none.
    expect(isSameExplanation(current, { criterion: current.criterion, dependencies: current.dependencies } as never)).toBe(true);
  });
});

/**
 * Build a relationship batch element.
 *
 * @param relationshipType The relationship type.
 * @param from The source.
 * @param to The target.
 * @param deleted True for a delete event.
 * @returns The element.
 */
const relationshipElement = (relationshipType: string, from: FixtureElement, to: FixtureElement, deleted = false): BatchElement => ({
  id: `${from.id}-${relationshipType}-${to.id}`,
  kind: 'relationship',
  entityType: relationshipType,
  deleted,
  stix: buildRelationshipStix(`${from.id}-${relationshipType}-${to.id}`, relationshipType, from, to),
  fromId: from.id,
  fromType: from.type,
  toId: to.id,
  toType: to.type,
  relationshipType,
  attributesChanged: true,
});

describe('scoringCriteriaToRecheck', () => {
  const pir = buildPir([criterionWith([TARGETS_SECTOR, USES_MALWARE_TARGETING_SECTOR])]);
  const intrusionSet = { id: INTRUSION_SET.id, entityType: INTRUSION_SET.type };

  it('re-checks the criterion of a link rule when its relationship to a target is created or deleted', () => {
    expect(scoringCriteriaToRecheck(relationshipElement('targets', INTRUSION_SET, SECTOR), intrusionSet, pir)).toEqual(['criterion-1']);
    expect(scoringCriteriaToRecheck(relationshipElement('targets', INTRUSION_SET, SECTOR, true), intrusionSet, pir)).toEqual(['criterion-1']);
  });

  it('re-checks the criterion of a path rule on its first hop', () => {
    expect(scoringCriteriaToRecheck(relationshipElement('uses', INTRUSION_SET, MALWARE), intrusionSet, pir)).toEqual(['criterion-1']);
  });

  it('ignores relationships of other types and to other targets', () => {
    const other: FixtureElement = { id: 'other-sector', type: 'Sector', standardId: 'identity--x' };
    expect(scoringCriteriaToRecheck(relationshipElement('related-to', INTRUSION_SET, SECTOR), intrusionSet, pir)).toEqual([]);
    expect(scoringCriteriaToRecheck(relationshipElement('targets', INTRUSION_SET, other), intrusionSet, pir)).toEqual([]);
  });

  it('re-checks the criterion of a property rule on an update of the entity', () => {
    const propertyPir = buildPir([criterionWith([FINANCIAL_GAIN])]);
    const element: BatchElement = {
      id: INTRUSION_SET.id,
      kind: 'entity',
      entityType: INTRUSION_SET.type,
      deleted: false,
      stix: buildEntityStix(INTRUSION_SET),
      attributesChanged: true,
    };
    expect(scoringCriteriaToRecheck(element, intrusionSet, propertyPir)).toEqual(['criterion-1']);
  });
});

describe('scoringPathExpansions', () => {
  it('lists the subjects linked to an intermediate whose second hop changed', async () => {
    mockRelations([storedRelation('r1', 'uses', INTRUSION_SET, MALWARE)]);
    const pir = buildPir([criterionWith([USES_MALWARE_TARGETING_SECTOR])]);
    const secondHop = relationshipElement('targets', MALWARE, SECTOR, true);

    const expansions = await scoringPathExpansions(testContext, pir, [secondHop]);

    expect(expansions).toEqual([{
      candidate: { id: INTRUSION_SET.id, entityType: INTRUSION_SET.type },
      criterionId: 'criterion-1',
      element: secondHop,
    }]);
  });
});
