import { beforeAll, describe, expect, it, vi } from 'vitest';
import { FilterMode, FilterOperator } from '../../../../../src/generated/graphql';
import { getFullFilterKeyTestersMap } from '../../../../../src/utils/filtering/filtering-stix/stix-testers';
import { SYSTEM_USER } from '../../../../../src/utils/access';
import { testContext } from '../../../../utils/testQuery';
import { buildPirRuleProfiles, buildRuleProfile, rulesToRecheck } from '../../../../../src/modules/pir/engine/pir-engine-rules';
import type { BatchElement, Candidate } from '../../../../../src/modules/pir/engine/pir-engine-types';
import type { ParsedPir } from '../../../../../src/modules/pir/pir-types';
import {
  ATTACK_PATTERN,
  buildAndFilterGroup,
  buildCriterion,
  buildEntityStix,
  buildFilterGroup,
  buildPir,
  buildRelationshipStix,
  buildRule,
  type FixtureElement,
  INTRUSION_SET,
  MALWARE,
  REPORT,
  SECTOR,
} from './pir-engine-fixtures';

// The text operators, listed here rather than read from the engine: dropping one there must fail these tests.
const TEXT_OPERATORS = [
  'search',
  'contains',
  'not_contains',
  'starts_with',
  'not_starts_with',
  'ends_with',
  'not_ends_with',
];

// The custom field testers are read from the cache, not available in unit tests: no custom field is defined.
vi.mock('../../../../../src/modules/customField/custom-field-stix-utils', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../../src/modules/customField/custom-field-stix-utils')>(),
  getCustomFieldsStixFilterTesters: async () => ({}),
}));

let testerKeys: Set<string>;

beforeAll(async () => {
  testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(testContext, SYSTEM_USER)));
});

const USES_TO_MALWARE = buildRule('relationship', buildFilterGroup('entity_type', ['uses']), 'to');
const TARGETS_FROM = buildRule('relationship', buildFilterGroup('entity_type', ['targets']), 'from');
const MALWARE_TYPES = buildRule('entity', buildFilterGroup('malware_types', ['ransomware']));
const REPORT_TYPES = buildRule('container', buildFilterGroup('report_types', ['threat-report']));

/**
 * Build the batch element of an entity event.
 *
 * @param entity The entity.
 * @param deleted True for a delete event.
 * @returns A batch element.
 */
const buildEntityElement = (entity: FixtureElement, deleted = false): BatchElement => ({
  id: entity.id,
  kind: entity.type === 'Report' ? 'container' : 'entity',
  entityType: entity.type,
  deleted,
  created: !deleted,
  stix: buildEntityStix(entity),
  attributesChanged: true,
});

/**
 * Build the batch element of a relationship event.
 *
 * @param relationshipType The relationship type.
 * @param from The source entity.
 * @param to The target entity.
 * @returns A batch element.
 */
const buildRelationshipElement = (relationshipType: string, from: FixtureElement, to: FixtureElement): BatchElement => ({
  id: `${relationshipType}-internal-id`,
  kind: 'relationship',
  entityType: relationshipType,
  deleted: false,
  created: true,
  stix: buildRelationshipStix(`${relationshipType}-internal-id`, relationshipType, from, to),
  fromId: from.id,
  fromType: from.type,
  toId: to.id,
  toType: to.type,
  relationshipType,
  attributesChanged: true,
});

/**
 * Turn an entity into a candidate.
 *
 * @param entity The entity.
 * @returns A candidate.
 */
const toCandidate = (entity: FixtureElement): Candidate => ({ id: entity.id, entityType: entity.type });

/**
 * Run rulesToRecheck with the profiles of the PIR.
 *
 * @param element The batch element.
 * @param candidate The candidate.
 * @param pir The PIR.
 * @returns The rules to re-check.
 */
const recheck = (element: BatchElement, candidate: Candidate, pir: ParsedPir) => {
  return rulesToRecheck(element, candidate, pir, buildPirRuleProfiles(pir, testerKeys));
};

describe('Pir engine: buildRuleProfile()', () => {
  it('profile: targets ∧ toId is payloadAnswerable', () => {
    const rule = buildRule('relationship', buildAndFilterGroup([['entity_type', ['targets']], ['toId', [SECTOR.id]]]), 'from');
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.keys).toEqual(['entity_type', 'toId']);
    expect(profile.payloadAnswerable).toBe(true);
    expect(profile.relationshipTypes).toEqual(['targets']);
    expect(profile.dynamicEnds).toEqual([]);
  });

  it('profile: malware_types is not payloadAnswerable', () => {
    const profile = buildRuleProfile(MALWARE_TYPES, testerKeys);

    expect(profile.payloadAnswerable).toBe(false);
    expect(profile.idsOnly).toBe(false);
  });

  it.each(TEXT_OPERATORS)('profile: text operator %s on description is not payloadAnswerable', (operator) => {
    const textRule = buildRule('entity', buildFilterGroup('description', ['text'], operator as FilterOperator));
    const equalRule = buildRule('entity', buildFilterGroup('description', ['text'], FilterOperator.Eq));

    expect(buildRuleProfile(textRule, testerKeys).payloadAnswerable).toBe(false);
    expect(buildRuleProfile(equalRule, testerKeys).payloadAnswerable).toBe(true);
  });

  it('profile: text operator inside a nested group is not payloadAnswerable', () => {
    const nested = buildFilterGroup('description', ['text'], FilterOperator.Contains);
    const rule = buildRule('entity', {
      ...buildFilterGroup('description', ['text'], FilterOperator.Eq),
      filterGroups: [nested],
    });

    expect(buildRuleProfile(rule, testerKeys).payloadAnswerable).toBe(false);
  });

  it.each(TEXT_OPERATORS)('profile: text operator %s sets hasTextOperator, equality does not', (operator) => {
    const textRule = buildRule('entity', buildFilterGroup('description', ['text'], operator as FilterOperator));
    const equalRule = buildRule('entity', buildFilterGroup('description', ['text'], FilterOperator.Eq));

    expect(buildRuleProfile(textRule, testerKeys).hasTextOperator).toBe(true);
    expect(buildRuleProfile(equalRule, testerKeys).hasTextOperator).toBe(false);
  });

  it('profile: a text operator in a nested group of a relationship rule with dynamicTo sets hasTextOperator', () => {
    const rule = buildRule(
      'relationship',
      {
        ...buildFilterGroup('dynamicTo', [buildFilterGroup('confidence', ['80'], FilterOperator.Gte)]),
        filterGroups: [buildFilterGroup('description', ['text'], FilterOperator.Contains)],
      },
      'from',
    );

    expect(buildRuleProfile(rule, testerKeys).hasTextOperator).toBe(true);
  });

  it('profile: dynamicFrom on the other end fills otherEndReaches', () => {
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['regardingOf', [{ key: 'relationship_type', values: ['targets'] }, { key: 'id', values: [SECTOR.id] }]],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.otherEndReaches).toEqual([{
      end: 'from',
      otherEndTypes: ['Threat-Actor-Group'],
      triggers: [{ relationshipTypes: ['targets'], ids: [SECTOR.id] }],
    }]);
  });

  it('profile: dynamicTo on the relationship side fills entityToFlagTriggers', () => {
    const vulnerability = buildAndFilterGroup([
      ['entity_type', ['Vulnerability']],
      ['regardingOf', [{ key: 'relationship_type', values: ['has'] }, { key: 'id', values: [MALWARE.id] }]],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicTo', [vulnerability]), 'to');
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.entityToFlagTriggers).toEqual([{ relationshipTypes: ['has'], ids: [MALWARE.id] }]);
    expect(profile.otherEndReaches).toEqual([]);
  });

  it('profile: ids-only entity rule is idsOnly', () => {
    const rule = buildRule('entity', buildAndFilterGroup([['ids', [MALWARE.id]], ['entity_type', ['Malware']]]));
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.idsOnly).toBe(true);
    expect(profile.payloadAnswerable).toBe(true);
  });

  it('profile: dynamicTo sets dynamicEnds to and is not payloadAnswerable', () => {
    const rule = buildRule(
      'relationship',
      buildAndFilterGroup([['entity_type', ['has']], ['dynamicTo', [buildFilterGroup('x_opencti_product', ['chrome'])]]]),
      'from',
    );
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.dynamicEnds).toEqual(['to']);
    expect(profile.payloadAnswerable).toBe(false);
    expect(profile.relationshipTypes).toEqual(['has']);
  });

  it('profile: a rule holding dynamicFrom and dynamicTo lists both ends', () => {
    const rule = buildRule(
      'relationship',
      buildAndFilterGroup([
        ['entity_type', ['uses']],
        ['dynamicFrom', [buildFilterGroup('confidence', ['80'], FilterOperator.Gte)]],
        ['dynamicTo', [buildFilterGroup('x_mitre_platforms', ['windows'])]],
      ]),
      'to',
    );
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.dynamicEnds).toEqual(['from', 'to']);
    expect(profile.payloadAnswerable).toBe(false);
  });

  it('profile: dynamic keys of an entity rule set no dynamic end', () => {
    const rule = buildRule('entity', buildFilterGroup('dynamicTo', [buildFilterGroup('confidence', ['80'], FilterOperator.Gte)]));
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.dynamicEnds).toEqual([]);
  });

  it('profile: regardingOf with not_eq lists its relationship type', () => {
    const rule = buildRule('entity', buildFilterGroup(
      'regardingOf',
      [{ key: 'id', values: [ATTACK_PATTERN.id] }, { key: 'relationship_type', values: ['uses'] }],
      FilterOperator.NotEq,
    ));
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.regardingOfTypes).toEqual(['uses']);
    expect(profile.payloadAnswerable).toBe(false);
  });

  it('profile: regardingOf without relationship type reads every relationship', () => {
    const rule = buildRule('entity', buildFilterGroup('regardingOf', [{ key: 'id', values: [ATTACK_PATTERN.id] }]));
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.regardingOfTypes).toEqual(['stix-relationship']);
  });
});

describe('Pir engine: rulesToRecheck()', () => {
  it('throws when the profiles were not built for the PIR', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [USES_TO_MALWARE, TARGETS_FROM])]);
    const element = buildRelationshipElement('uses', INTRUSION_SET, MALWARE);

    expect(() => rulesToRecheck(element, toCandidate(MALWARE), pir, new Map())).toThrow('Missing PIR rule profile');
  });

  it('a relationship the candidate is not an end of re-checks nothing', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, USES_TO_MALWARE])]);
    const element = buildRelationshipElement('targets', INTRUSION_SET, SECTOR);

    expect(recheck(element, toCandidate(MALWARE), pir)).toEqual([]);
  });

  it('an entity event re-checks nothing for another entity', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, USES_TO_MALWARE])]);

    expect(recheck(buildEntityElement(INTRUSION_SET), toCandidate(MALWARE), pir)).toEqual([]);
  });

  it('entity update with an OR criterion of relationship rules re-checks nothing', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [USES_TO_MALWARE, TARGETS_FROM])]);

    expect(recheck(buildEntityElement(MALWARE), toCandidate(MALWARE), pir)).toEqual([]);
  });

  it('entity update with an AND criterion holding an entity rule re-checks all rules', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, USES_TO_MALWARE, REPORT_TYPES])]);

    expect(recheck(buildEntityElement(MALWARE), toCandidate(MALWARE), pir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
      { criterionId: 'c1', ruleIndex: 2 },
    ]);
  });

  it('entity update with an OR criterion re-checks its entity rules only', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [USES_TO_MALWARE, MALWARE_TYPES])]);

    expect(recheck(buildEntityElement(MALWARE), toCandidate(MALWARE), pir)).toEqual([{ criterionId: 'c1', ruleIndex: 1 }]);
  });

  it('entity delete re-checks nothing', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, USES_TO_MALWARE])]);

    expect(recheck(buildEntityElement(MALWARE, true), toCandidate(MALWARE), pir)).toEqual([]);
  });

  it('a uses relationship with the candidate on the rule side re-checks that relationship rule', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [USES_TO_MALWARE, TARGETS_FROM])]);
    const element = buildRelationshipElement('uses', INTRUSION_SET, MALWARE);

    expect(recheck(element, toCandidate(MALWARE), pir)).toEqual([{ criterionId: 'c1', ruleIndex: 0 }]);
  });

  it('a type in an OR next to another condition does not restrict the re-check', () => {
    const typeOrTarget = buildRule('relationship', {
      ...buildAndFilterGroup([['entity_type', ['uses']], ['toId', [SECTOR.id]]]),
      mode: FilterMode.Or,
    }, 'from');
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [typeOrTarget])]);
    const element = buildRelationshipElement('targets', MALWARE, SECTOR);

    expect(buildRuleProfile(typeOrTarget, testerKeys).relationshipTypes).toEqual([]);
    expect(recheck(element, toCandidate(MALWARE), pir)).toEqual([{ criterionId: 'c1', ruleIndex: 0 }]);
  });

  it('a negated type does not restrict the re-check', () => {
    const notUses = buildRule('relationship', buildFilterGroup('entity_type', ['uses'], FilterOperator.NotEq), 'from');
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [notUses])]);
    const element = buildRelationshipElement('targets', MALWARE, SECTOR);

    expect(buildRuleProfile(notUses, testerKeys).relationshipTypes).toEqual([]);
    expect(recheck(element, toCandidate(MALWARE), pir)).toEqual([{ criterionId: 'c1', ruleIndex: 0 }]);
  });

  it('an OR of typed branches restricts the re-check to their types', () => {
    const branches = buildRule('relationship', {
      mode: FilterMode.Or,
      filters: [],
      filterGroups: [
        buildAndFilterGroup([['entity_type', ['uses']], ['toId', [ATTACK_PATTERN.id]]]),
        buildAndFilterGroup([['entity_type', ['targets']], ['toId', [SECTOR.id]]]),
      ],
    }, 'from');
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [branches])]);

    expect(buildRuleProfile(branches, testerKeys).relationshipTypes).toEqual(['uses', 'targets']);
    expect(recheck(buildRelationshipElement('targets', MALWARE, SECTOR), toCandidate(MALWARE), pir))
      .toEqual([{ criterionId: 'c1', ruleIndex: 0 }]);
    expect(recheck(buildRelationshipElement('exploits', MALWARE, SECTOR), toCandidate(MALWARE), pir)).toEqual([]);
  });

  it('a uses relationship with the candidate on the other side and no dynamic key re-checks nothing', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Intrusion-Set', 'Malware'], [USES_TO_MALWARE])]);
    const element = buildRelationshipElement('uses', INTRUSION_SET, MALWARE);

    expect(recheck(element, toCandidate(INTRUSION_SET), pir)).toEqual([]);
  });

  it('a relationship on the rule side of an AND criterion re-checks its entity and container rules', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, USES_TO_MALWARE, REPORT_TYPES])]);
    const element = buildRelationshipElement('uses', INTRUSION_SET, MALWARE);

    expect(recheck(element, toCandidate(MALWARE), pir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
      { criterionId: 'c1', ruleIndex: 2 },
    ]);
  });

  it('an entity on the other end of a dynamicTo rule re-checks nothing (expanded by the batch engine)', () => {
    const software: FixtureElement = { id: 'software-internal-id', type: 'Software', standardId: 'software--5a91274b-6c2c-4ab0-b4db-8d5f2f416f06' };
    const hasChrome = buildRule(
      'relationship',
      buildAndFilterGroup([['entity_type', ['has']], ['dynamicTo', [buildFilterGroup('x_opencti_product', ['chrome'])]]]),
      'from',
    );
    const pir = buildPir([buildCriterion('c1', 'or', ['Vulnerability'], [hasChrome])]);

    expect(recheck(buildEntityElement(software), toCandidate(software), pir)).toEqual([]);
  });

  it('another relationship type with an entity rule using regardingOf on it re-checks that entity rule', () => {
    const doesNotTarget = buildRule('entity', buildFilterGroup(
      'regardingOf',
      [{ key: 'id', values: [SECTOR.id] }, { key: 'relationship_type', values: ['targets'] }],
      FilterOperator.NotEq,
    ));
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [USES_TO_MALWARE, doesNotTarget])]);
    const element = buildRelationshipElement('targets', MALWARE, SECTOR);

    expect(recheck(element, toCandidate(MALWARE), pir)).toEqual([{ criterionId: 'c1', ruleIndex: 1 }]);
  });

  it('a container event with a candidate among its objects re-checks its container rule', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [MALWARE_TYPES, REPORT_TYPES])]);

    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), pir)).toEqual([{ criterionId: 'c1', ruleIndex: 1 }]);
  });

  it('a container event re-checks an entity rule using regardingOf on its membership', () => {
    const inReport = buildRule('entity', buildFilterGroup('regardingOf', [
      { key: 'relationship_type', values: ['object'] },
      { key: 'id', values: [REPORT.id] },
    ]));
    const inAnything = buildRule('entity', buildFilterGroup('regardingOf', [{ key: 'id', values: [REPORT.id] }]));
    const usesReport = buildRule('entity', buildFilterGroup('regardingOf', [
      { key: 'relationship_type', values: ['uses'] },
      { key: 'id', values: [REPORT.id] },
    ]));
    const orPir = buildPir([buildCriterion('c1', 'or', ['Malware'], [MALWARE_TYPES, inReport, inAnything, usesReport])]);
    const andPir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, inReport])]);
    const otherReport = buildEntityElement({
      ...REPORT,
      id: 'other-report-internal-id',
      standardId: 'report--7cb3496d-8e4f-4cd2-96fd-af417b638b08',
    });

    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), orPir)).toEqual([
      { criterionId: 'c1', ruleIndex: 1 },
      { criterionId: 'c1', ruleIndex: 2 },
    ]);
    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), andPir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
    ]);
    expect(recheck(otherReport, toCandidate(MALWARE), orPir)).toEqual([]);
  });

  it('a container event re-checks every rule of an AND criterion holding a container rule', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, REPORT_TYPES])]);

    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), pir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
    ]);
  });

  it('a relationship of the entity to flag read by the dynamic group on the relationship side re-checks that rule (second step)', () => {
    const software: FixtureElement = {
      id: 'software-internal-id',
      type: 'Software',
      standardId: 'software--5a91274b-6c2c-4ab0-b4db-8d5f2f416f06',
    };
    const vulnerability: FixtureElement = {
      id: 'vulnerability-internal-id',
      type: 'Vulnerability',
      standardId: 'vulnerability--6ba2385c-7d3e-4bc1-85ec-9e306a527a07',
    };
    const targetsVulnerabilityOfSoftware = buildRule(
      'relationship',
      buildAndFilterGroup([
        ['entity_type', ['targets']],
        ['dynamicTo', [buildFilterGroup('regardingOf', [
          { key: 'relationship_type', values: ['has'] },
          { key: 'id', values: [software.id] },
        ])]],
      ]),
      'to',
    );
    const pir = buildPir([buildCriterion('c1', 'and', ['Vulnerability'], [targetsVulnerabilityOfSoftware, MALWARE_TYPES])]);

    expect(recheck(buildRelationshipElement('has', software, vulnerability), toCandidate(vulnerability), pir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
    ]);
    expect(recheck(buildRelationshipElement('has', MALWARE, vulnerability), toCandidate(vulnerability), pir)).toEqual([]);
  });

  it('a container read by the dynamic group on the relationship side re-checks that rule for its objects (second step)', () => {
    const usedFromReport = buildRule(
      'relationship',
      buildAndFilterGroup([
        ['entity_type', ['uses']],
        ['dynamicTo', [buildFilterGroup('regardingOf', [
          { key: 'relationship_type', values: ['object'] },
          { key: 'id', values: [REPORT.id] },
        ])]],
      ]),
      'to',
    );
    const orPir = buildPir([buildCriterion('c1', 'or', ['Malware'], [usedFromReport, MALWARE_TYPES])]);
    const andPir = buildPir([buildCriterion('c1', 'and', ['Malware'], [usedFromReport, MALWARE_TYPES])]);
    const otherReport = buildEntityElement({
      ...REPORT,
      id: 'other-report-internal-id',
      standardId: 'report--7cb3496d-8e4f-4cd2-96fd-af417b638b08',
    });

    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), orPir)).toEqual([{ criterionId: 'c1', ruleIndex: 0 }]);
    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), andPir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
    ]);
    expect(recheck(otherReport, toCandidate(MALWARE), orPir)).toEqual([]);
  });

  it('skips the criteria whose entity_types_to_flag do not include the candidate', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Intrusion-Set'], [MALWARE_TYPES])]);

    expect(recheck(buildEntityElement(MALWARE), toCandidate(MALWARE), pir)).toEqual([]);
  });
});
