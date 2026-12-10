import { afterAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById } from '../../../src/database/middleware';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { changeEntityType } from '../../../src/database/change-type';
import { applyRulesOnRelations } from '../../../src/manager/ruleManager';
import { getRule } from '../../../src/domain/rules';
import { addIndicator } from '../../../src/modules/indicator/indicator-domain';
import { READ_INDEX_INFERRED_RELATIONSHIPS } from '../../../src/database/utils';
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
const loadRule = async (id: string) => await getRule(testContext, ADMIN_USER, id) as RuleRuntime;
const changeType = async (id: string, fromType: string, toType: string, rule: RuleRuntime) => {
  const result = await changeEntityType(testContext, ADMIN_USER, id, { fromType, toType }, undefined, { rules: [rule] });
  // Values the new type has no field for go to a note, deleted with the rest
  if (result.noteId) createdIds.push({ id: result.noteId, type: ENTITY_TYPE_CONTAINER_NOTE });
  return result;
};

// Rules are passed to the engine and applied directly, without activating them platform-wide
describe('Change of type: inferences', () => {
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
    expect(await inferred(RELATION_LOCATED_AT, group.internal_id, country.internal_id)).toHaveLength(1);

    // Located at becomes originates from for an intrusion set: the location rule no longer applies
    await changeType(group.internal_id, ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_INTRUSION_SET, rule);

    expect(await inferred(RELATION_LOCATED_AT, group.internal_id, country.internal_id)).toHaveLength(0);
  });

  const sightedArsenal = async (type: string) => {
    const name = `CTI ${type} ${suffix}`;
    const arsenal = await create(type, type === ENTITY_TYPE_MALWARE ? { name, is_family: true } : { name });
    const organization = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `CTI organization ${type} ${suffix}` });
    const indicator = await addIndicator(testContext, ADMIN_USER, {
      name: `CTI indicator ${type} ${suffix}`, pattern: `[domain-name:value = 'cti-${type.toLowerCase()}-${suffix}.com']`, pattern_type: 'stix',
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
});
