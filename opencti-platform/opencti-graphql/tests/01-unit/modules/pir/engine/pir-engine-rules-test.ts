import { beforeAll, describe, expect, it, vi } from 'vitest';
import { FilterOperator } from '../../../../../src/generated/graphql';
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
    expect(profile.dynamicEnd).toBeNull();
  });

  it('profile: malware_types is not payloadAnswerable', () => {
    const profile = buildRuleProfile(MALWARE_TYPES, testerKeys);

    expect(profile.payloadAnswerable).toBe(false);
    expect(profile.idsOnly).toBe(false);
  });

  it('profile: ids-only entity rule is idsOnly', () => {
    const rule = buildRule('entity', buildAndFilterGroup([['ids', [MALWARE.id]], ['entity_type', ['Malware']]]));
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.idsOnly).toBe(true);
    expect(profile.payloadAnswerable).toBe(true);
  });

  it('profile: dynamicTo sets dynamicEnd to and is not payloadAnswerable', () => {
    const rule = buildRule(
      'relationship',
      buildAndFilterGroup([['entity_type', ['has']], ['dynamicTo', [buildFilterGroup('x_opencti_product', ['chrome'])]]]),
      'from',
    );
    const profile = buildRuleProfile(rule, testerKeys);

    expect(profile.dynamicEnd).toBe('to');
    expect(profile.payloadAnswerable).toBe(false);
    expect(profile.relationshipTypes).toEqual(['has']);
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
});

describe('Pir engine: rulesToRecheck()', () => {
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

  it('a container event re-checks every rule of an AND criterion holding a container rule', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Malware'], [MALWARE_TYPES, REPORT_TYPES])]);

    expect(recheck(buildEntityElement(REPORT), toCandidate(MALWARE), pir)).toEqual([
      { criterionId: 'c1', ruleIndex: 0 },
      { criterionId: 'c1', ruleIndex: 1 },
    ]);
  });

  it('skips the criteria whose subject_types do not include the candidate', () => {
    const pir = buildPir([buildCriterion('c1', 'and', ['Intrusion-Set'], [MALWARE_TYPES])]);

    expect(recheck(buildEntityElement(MALWARE), toCandidate(MALWARE), pir)).toEqual([]);
  });
});
