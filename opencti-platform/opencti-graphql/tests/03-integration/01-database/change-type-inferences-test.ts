import { afterAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createInferredRelation, createRelation, deleteElementById } from '../../../src/database/middleware';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { applyQueuedRules, changeEntityType } from '../../../src/database/change-type';
import { applyRulesOnRelations } from '../../../src/manager/ruleManager';
import { getRule } from '../../../src/domain/rules';
import { addIndicator } from '../../../src/modules/indicator/indicator-domain';
import { READ_INDEX_INFERRED_RELATIONSHIPS, wait } from '../../../src/database/utils';
import { redisPeekChangeTypePendingRules, redisPushChangeTypePendingRules } from '../../../src/database/redis';
import { createRuleContent } from '../../../src/rules/rules-utils';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import { FunctionalError } from '../../../src/config/errors';
import { ABSTRACT_STIX_CORE_OBJECT } from '../../../src/schema/general';
import {
  ENTITY_TYPE_ATTACK_PATTERN,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_CONTAINER_NOTE,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_CITY,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_MALWARE,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
  ENTITY_TYPE_TOOL,
} from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../../../src/modules/threatActorIndividual/threatActorIndividual-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { RELATION_ATTRIBUTED_TO, RELATION_EMPLOYED_BY, RELATION_INDICATES, RELATION_LOCATED_AT, RELATION_TARGETS, RELATION_USES } from '../../../src/schema/stixCoreRelationship';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';
import type { RuleRuntime } from '../../../src/types/rules';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import type { StixRelation } from '../../../src/types/stix-2-1-sro';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';

const suffix = Date.now();
const createdIds: Array<{ id: string; type: string }> = [];
const create = async (type: string, input: Record<string, unknown>) => {
  const element = await createEntity(testContext, ADMIN_USER, input, type) as BasicStoreEntity;
  createdIds.push({ id: element.internal_id, type });
  return element;
};
const relate = async (fromId: string, toId: string, relationshipType: string) => {
  return createRelation(testContext, ADMIN_USER, { fromId, toId, relationship_type: relationshipType }) as Promise<BasicStoreRelation>;
};
const inferred = (relationshipType: string, fromId: string, toId: string) => {
  return fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, relationshipType, { fromId, toId, indices: [READ_INDEX_INFERRED_RELATIONSHIPS] });
};
// Ids of the elements deleted on the stream since an event
const deletedOnStreamSince = async (startEventId: string) => {
  const deleted: string[] = [];
  await fetchStreamEventsRangeFromEventId<any>(startEventId, (events) => {
    deleted.push(...events.filter((e) => e.data.type === 'delete').map((e) => e.data.data.id));
  }, { streamBatchSize: 5000 });
  return deleted;
};
const loadRule = async (id: string) => await getRule(testContext, ADMIN_USER, id) as RuleRuntime;
const changeType = async (id: string, fromType: string, toType: string, rule: RuleRuntime) => {
  const result = await changeEntityType(testContext, ADMIN_USER, id, { fromType, toType }, undefined, { rules: [rule] });
  expect(await redisPeekChangeTypePendingRules(id)).toBeNull();
  // Values the new type has no field for go to a note, deleted with the rest
  if (result.noteId) createdIds.push({ id: result.noteId, type: ENTITY_TYPE_CONTAINER_NOTE });
  return result;
};

// Rules are passed to the engine and applied directly, without activating them platform-wide
describe('RFC-OCTI-0013/TST-003 Change of type: inferences', () => {
  afterAll(async () => {
    // Entities changed type during the tests: deleted by their abstract type
    for (const { id } of createdIds.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
  });

  it('keeps, creates and removes "uses" inferences when an individual becomes an intrusion set', async () => {
    const rule = await loadRule('attribution_use');
    const individual = await create(ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, { name: `CTI individual ${suffix}` });
    const group = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `CTI group ${suffix}` });
    const campaign = await create(ENTITY_TYPE_CAMPAIGN, { name: `CTI campaign ${suffix}` });
    const attackPattern = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `CTI attack pattern ${suffix}` });
    const campaignAttackPattern = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `CTI campaign attack pattern ${suffix}` });
    // Kept relations: the campaign is attributed to the individual and uses an attack pattern, so the individual uses it too
    const campaignAttribution = await relate(campaign.internal_id, individual.internal_id, RELATION_ATTRIBUTED_TO);
    const campaignUses = await relate(campaign.internal_id, campaignAttackPattern.internal_id, RELATION_USES);
    // Converted relation: employed by the group becomes attributed to the group for an intrusion set
    await relate(individual.internal_id, group.internal_id, RELATION_EMPLOYED_BY);
    const individualUses = await relate(individual.internal_id, attackPattern.internal_id, RELATION_USES);
    await applyRulesOnRelations([campaignAttribution.internal_id, campaignUses.internal_id, individualUses.internal_id], [rule]);
    expect(await inferred(RELATION_USES, individual.internal_id, campaignAttackPattern.internal_id)).toHaveLength(1);
    expect(await inferred(RELATION_USES, group.internal_id, attackPattern.internal_id)).toHaveLength(0);

    await changeType(individual.internal_id, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, ENTITY_TYPE_INTRUSION_SET, rule);

    // Kept: it doesn't depend on a converted relation
    expect(await inferred(RELATION_USES, individual.internal_id, campaignAttackPattern.internal_id)).toHaveLength(1);
    // Created: the converted relation (attributed to the group) now matches the rule
    expect(await inferred(RELATION_USES, group.internal_id, attackPattern.internal_id)).toHaveLength(1);
  });

  it('removes a location inference that depended on a converted relation', async () => {
    const rule = await loadRule('location_location');
    const group = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `CTI located group ${suffix}` });
    const city = await create(ENTITY_TYPE_LOCATION_CITY, { name: `CTI city ${suffix}` });
    const country = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `CTI country ${suffix}` });
    const groupLocatedAt = await relate(group.internal_id, city.internal_id, RELATION_LOCATED_AT);
    const cityLocatedAt = await relate(city.internal_id, country.internal_id, RELATION_LOCATED_AT);
    await applyRulesOnRelations([groupLocatedAt.internal_id, cityLocatedAt.internal_id], [rule]);
    const [inference] = await inferred(RELATION_LOCATED_AT, group.internal_id, country.internal_id);
    expect(inference).toBeDefined();
    const { lastEventId } = await fetchStreamInfo();

    // Located at becomes originates from for an intrusion set: the location rule no longer applies
    await changeType(group.internal_id, ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_INTRUSION_SET, rule);

    expect(await inferred(RELATION_LOCATED_AT, group.internal_id, country.internal_id)).toHaveLength(0);
    // Cleaned before the retype: an intrusion set can't be located at a country, so its STIX could not be built after it,
    // and the inference would go without a delete event
    expect(await deletedOnStreamSince(lastEventId)).toContain(inference.standard_id);
  });

  const sightedArsenal = async (type: string, label: string = type) => {
    const name = `CTI ${label} ${suffix}`;
    const arsenal = await create(type, type === ENTITY_TYPE_MALWARE ? { name, is_family: true } : { name });
    const organization = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `CTI organization ${label} ${suffix}` });
    const indicator = await addIndicator(testContext, ADMIN_USER, {
      name: `CTI indicator ${label} ${suffix}`, pattern: `[domain-name:value = 'cti-${label.toLowerCase()}-${suffix}.com']`, pattern_type: 'stix',
    } as any) as BasicStoreEntity;
    createdIds.push({ id: indicator.internal_id, type: indicator.entity_type });
    const indicates = await relate(indicator.internal_id, arsenal.internal_id, RELATION_INDICATES);
    const sighting = await relate(indicator.internal_id, organization.internal_id, STIX_SIGHTING_RELATIONSHIP);
    return { arsenal, organization, relationIds: [indicates.internal_id, sighting.internal_id] };
  };

  it('removes a targets inference when the rule no longer matches the new type (malware to tool)', async () => {
    const rule = await loadRule('indicate_sighted');
    const { arsenal, organization, relationIds } = await sightedArsenal(ENTITY_TYPE_MALWARE);
    await applyRulesOnRelations(relationIds, [rule]);
    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(1);

    // "indicates" is kept, but the rule only applies to malware, not to tools
    await changeType(arsenal.internal_id, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL, rule);

    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(0);
  });

  it('creates a targets inference when the rule now matches the new type (tool to malware)', async () => {
    const rule = await loadRule('indicate_sighted');
    const { arsenal, organization, relationIds } = await sightedArsenal(ENTITY_TYPE_TOOL);
    await applyRulesOnRelations(relationIds, [rule]);
    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(0);

    await changeType(arsenal.internal_id, ENTITY_TYPE_TOOL, ENTITY_TYPE_MALWARE, rule);

    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(1);
  });

  it('rechecks an inferred relation kept with the entity (tool to malware)', async () => {
    const rule = await loadRule('indicate_sighted');
    const arsenal = await create(ENTITY_TYPE_TOOL, { name: `CTI inferred tool ${suffix}` });
    const organization = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `CTI organization inferred ${suffix}` });
    const indicator = await addIndicator(testContext, ADMIN_USER, {
      name: `CTI indicator inferred ${suffix}`, pattern: `[domain-name:value = 'cti-inferred-${suffix}.com']`, pattern_type: 'stix',
    } as any) as BasicStoreEntity;
    createdIds.push({ id: indicator.internal_id, type: indicator.entity_type });
    const sighting = await relate(indicator.internal_id, organization.internal_id, STIX_SIGHTING_RELATIONSHIP);
    // "indicates" is itself inferred: another rule produced it
    const ruleContent = createRuleContent('attribution_indicator_indicates', [indicator.internal_id, arsenal.internal_id, sighting.internal_id], [sighting.internal_id], {});
    await createInferredRelation(testContext, { fromId: indicator.internal_id, toId: arsenal.internal_id, relationship_type: RELATION_INDICATES }, ruleContent);
    await applyRulesOnRelations([sighting.internal_id], [rule]);
    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(0);

    await changeType(arsenal.internal_id, ENTITY_TYPE_TOOL, ENTITY_TYPE_MALWARE, rule);

    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(1);
  });

  it('keeps the rules that failed to apply, and applies them when the change is resumed', async () => {
    const rule = await loadRule('indicate_sighted');
    const { arsenal, organization, relationIds } = await sightedArsenal(ENTITY_TYPE_TOOL, 'retried-tool');
    await applyRulesOnRelations(relationIds, [rule]);
    const types = { fromType: ENTITY_TYPE_TOOL, toType: ENTITY_TYPE_MALWARE };
    // The rule fails once the entity is unlocked: the change is done, the inference is missing
    const failing = { ...rule, insert: async () => {
      throw new Error('Rule insert failed');
    } } as RuleRuntime;
    await expect(changeEntityType(testContext, ADMIN_USER, arsenal.internal_id, types, undefined, { rules: [failing] }))
      .rejects.toThrowError('Rule insert failed');
    expect(await redisPeekChangeTypePendingRules(arsenal.internal_id)).not.toBeNull();
    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(0);

    // The resumed run applies what is left
    await changeType(arsenal.internal_id, ENTITY_TYPE_TOOL, ENTITY_TYPE_MALWARE, rule);

    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(1);
  });

  it('applies each queued rule once when two runs drain the queue together', async () => {
    const rule = await loadRule('indicate_sighted');
    const { arsenal, organization, relationIds } = await sightedArsenal(ENTITY_TYPE_MALWARE, 'concurrent-malware');
    const [first, second] = relationIds;
    await redisPushChangeTypePendingRules(arsenal.internal_id, { ids: [first], ruleIds: [rule.id] });
    await redisPushChangeTypePendingRules(arsenal.internal_id, { ids: [second], ruleIds: [rule.id] });
    // A slow rule: the second drain reaches the queue while the first one still applies its head
    const applied: string[] = [];
    const slow = { ...rule, insert: async (element: StixRelation) => {
      applied.push(element.extensions[STIX_EXT_OCTI].id);
      await wait(1000);
      await rule.insert(element);
    } } as RuleRuntime;

    await Promise.all([applyQueuedRules(arsenal.internal_id, [slow]), applyQueuedRules(arsenal.internal_id, [slow])]);

    // Without a lock, both drains apply the first one and both pop: the second one is dropped without being applied
    expect(applied.sort()).toEqual([first, second].sort());
    expect(await redisPeekChangeTypePendingRules(arsenal.internal_id)).toBeNull();
    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(1);
  });

  it('skips a rule that fails with a functional error, and applies the rest of the queue', async () => {
    const rule = await loadRule('indicate_sighted');
    const { arsenal, organization, relationIds } = await sightedArsenal(ENTITY_TYPE_MALWARE, 'functional-malware');
    const [indicates, sighting] = relationIds;
    await redisPushChangeTypePendingRules(arsenal.internal_id, { ids: [indicates], ruleIds: [rule.id] });
    await redisPushChangeTypePendingRules(arsenal.internal_id, { ids: [sighting], ruleIds: [rule.id] });
    // Fails the same way on every run: retrying wouldn't help, and the head would block the entries after it
    const failing = { ...rule, insert: async (element: StixRelation) => {
      if (element.extensions[STIX_EXT_OCTI].id === indicates) throw FunctionalError('Rule refused');
      await rule.insert(element);
    } } as RuleRuntime;

    const failed = await applyQueuedRules(arsenal.internal_id, [failing]);

    expect(failed).toBe(1);
    expect(await redisPeekChangeTypePendingRules(arsenal.internal_id)).toBeNull();
    // Applied from the sighting, which comes after the failing entry
    expect(await inferred(RELATION_TARGETS, arsenal.internal_id, organization.internal_id)).toHaveLength(1);
  });

  it('reaches 100% only once the inferences are done', async () => {
    const rule = await loadRule('indicate_sighted');
    const { arsenal } = await sightedArsenal(ENTITY_TYPE_TOOL, 'progress-tool');
    const progress: Array<{ processed: number; expected: number }> = [];
    const types = { fromType: ENTITY_TYPE_TOOL, toType: ENTITY_TYPE_MALWARE };
    await changeEntityType(testContext, ADMIN_USER, arsenal.internal_id, types, async (p) => {
      progress.push(p);
    }, { rules: [rule] });

    const last = progress[progress.length - 1];
    expect(last.processed).toBe(last.expected);
    expect(progress.slice(0, -1).every((p) => p.processed < p.expected)).toBe(true);
  });
});
