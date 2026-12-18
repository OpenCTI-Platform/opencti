import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addIntrusionSet } from '../../src/domain/intrusionSet';
import { addIdentity } from '../../src/domain/identity';
import { IdentityType } from '../../src/generated/graphql';
import { createInferredRelation, createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../src/database/middleware';
import { elLoadById } from '../../src/database/engine';
import { convertStoreToStix_2_1 } from '../../src/database/stix-2-1-converter';
import { SYSTEM_USER } from '../../src/utils/access';
import { RELATION_TARGETS } from '../../src/schema/stixCoreRelationship';
import { STIX_SIGHTING_RELATIONSHIP } from '../../src/schema/stixSightingRelationship';
import { ENTITY_TYPE_IDENTITY_SECTOR, ENTITY_TYPE_INTRUSION_SET } from '../../src/schema/stixDomainObject';
import { createRuleContent } from '../../src/rules/rules-utils';
import PartOfTargetsRule from '../../src/rules/part-of-targets/PartOfTargetsRule';
import SightingIndicatorRule from '../../src/rules/sighting-indicator/SightingIndicatorRule';
import { testContext } from '../utils/testQuery';

// https://github.com/OpenCTI-Platform/opencti/issues/19745
// An inferred relationship with the same type, source, target and dates as a direct one
// used to get the same standard_id, and loading that STIX ID then failed.
describe('Inferred relationship standard_id (#19745)', () => {
  const createdElements: { id: string; entity_type: string }[] = [];
  let intrusionSetId: string;
  let sectorId: string;
  let direct: { internal_id: string; standard_id: string };
  let inferredId: string;
  let inferredStandardId: string;
  const startTime = '2025-09-25T00:00:00.000Z';
  const stopTime = '2025-10-25T00:00:00.000Z';

  beforeAll(async () => {
    const intrusionSet = await addIntrusionSet(testContext, SYSTEM_USER, { name: 'REGRESSION-19745 IntrusionSet' });
    intrusionSetId = intrusionSet.internal_id;
    createdElements.push({ id: intrusionSetId, entity_type: ENTITY_TYPE_INTRUSION_SET });
    const sector = await addIdentity(testContext, SYSTEM_USER, { name: 'REGRESSION-19745 Sector', type: IdentityType.Sector });
    sectorId = sector.internal_id;
    createdElements.push({ id: sectorId, entity_type: ENTITY_TYPE_IDENTITY_SECTOR });
    direct = await createRelation(testContext, SYSTEM_USER, {
      fromId: intrusionSetId,
      toId: sectorId,
      relationship_type: RELATION_TARGETS,
      start_time: startTime,
      stop_time: stopTime,
    });
    const ruleContent = createRuleContent(PartOfTargetsRule.id, [intrusionSetId, sectorId, direct.internal_id], [direct.internal_id], {
      start_time: startTime,
      stop_time: stopTime,
    });
    const inferred = await createInferredRelation(testContext, { fromId: intrusionSetId, toId: sectorId, relationship_type: RELATION_TARGETS }, ruleContent);
    inferredId = inferred?.element.internal_id as string;
    inferredStandardId = inferred?.element.standard_id as string;
  });

  afterAll(async () => {
    for (let i = 0; i < createdElements.length; i += 1) {
      const { id, entity_type: entityType } = createdElements[i];
      await deleteElementById(testContext, SYSTEM_USER, id, entityType);
    }
  });

  it('should not give an inferred relationship the standard_id of the direct one', async () => {
    expect(inferredId).toBeDefined();
    expect(inferredId).not.toBe(direct.internal_id);
    expect(inferredStandardId).toBe(`relationship--${inferredId}`);
    const loaded = await elLoadById(testContext, SYSTEM_USER, direct.standard_id);
    expect(loaded?.internal_id).toBe(direct.internal_id);
  });

  it('should keep the standard_id when a new explanation widens the dates of the inferred relationship', async () => {
    const earlierStart = '2025-01-01T00:00:00.000Z';
    const ruleContent = createRuleContent(PartOfTargetsRule.id, [intrusionSetId, sectorId, direct.internal_id, sectorId], [direct.internal_id, sectorId], {
      start_time: earlierStart,
      stop_time: stopTime,
    });
    await createInferredRelation(testContext, { fromId: intrusionSetId, toId: sectorId, relationship_type: RELATION_TARGETS }, ruleContent);
    const upserted = await elLoadById<any>(testContext, SYSTEM_USER, inferredId);
    expect(upserted?.start_time).toBe(earlierStart);
    expect(upserted?.standard_id).toBe(`relationship--${inferredId}`);
  });

  it('should export the inferred relationship with its own STIX id', async () => {
    const inferred = await storeLoadByIdWithRefs(testContext, SYSTEM_USER, inferredId);
    const stix = convertStoreToStix_2_1(inferred as any);
    expect(stix.id).toBe(`relationship--${inferredId}`);
  });

  it('should not give an inferred sighting the standard_id of the direct one', async () => {
    const directSighting = await createRelation(testContext, SYSTEM_USER, {
      fromId: intrusionSetId,
      toId: sectorId,
      relationship_type: STIX_SIGHTING_RELATIONSHIP,
      first_seen: startTime,
      last_seen: stopTime,
    });
    const ruleContent = createRuleContent(SightingIndicatorRule.id, [intrusionSetId, sectorId, directSighting.internal_id], [directSighting.internal_id], {
      first_seen: startTime,
      last_seen: stopTime,
    });
    const inferred = await createInferredRelation(testContext, { fromId: intrusionSetId, toId: sectorId, relationship_type: STIX_SIGHTING_RELATIONSHIP }, ruleContent);
    expect(inferred).toBeDefined();
    expect(inferred?.element.standard_id).toBe(`sighting--${inferred?.element.internal_id}`);
    const loaded = await elLoadById(testContext, SYSTEM_USER, directSighting.standard_id);
    expect(loaded?.internal_id).toBe(directSighting.internal_id);
  });
});
