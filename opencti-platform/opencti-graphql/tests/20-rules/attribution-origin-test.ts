import { describe, expect, it } from 'vitest';
import { SYSTEM_USER } from '../../src/utils/access';
import { createRelation, internalDeleteElementById } from '../../src/database/middleware';
import { RELATION_ATTRIBUTED_TO, RELATION_LOCATED_AT, RELATION_ORIGINATES_FROM } from '../../src/schema/stixCoreRelationship';
import { RULE_PREFIX } from '../../src/schema/general';
import {
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_INCIDENT,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
} from '../../src/schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../../src/modules/threatActorIndividual/threatActorIndividual-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../src/modules/organization/organization-types';
import { addIntrusionSet } from '../../src/domain/intrusionSet';
import { addCampaign } from '../../src/domain/campaign';
import { addIncident } from '../../src/domain/incident';
import { addThreatActorGroup } from '../../src/domain/threatActorGroup';
import { addThreatActorIndividual } from '../../src/modules/threatActorIndividual/threatActorIndividual-domain';
import { addOrganization } from '../../src/modules/organization/organization-domain';
import { addCountry } from '../../src/domain/country';
import AttributionOriginRule from '../../src/rules/attribution-origin/AttributionOriginRule';
import { activateRule, disableRule, getInferences, inferenceLookup } from '../utils/rule-utils';
import { FIVE_MINUTES, testContext, TEN_SECONDS } from '../utils/testQuery';
import { wait } from '../../src/database/utils';

const RULE = RULE_PREFIX + AttributionOriginRule.id;
const TLP_CLEAR_ID = 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9';

describe('Origin propagation via attribution rule', () => {
  it(
    'Should propagate the threat actor location as origin of the attributed entities',
    async () => {
      // ---- Create the dataset
      const intrusionSet = await addIntrusionSet(testContext, SYSTEM_USER, { name: 'Rule test intrusion set' });
      const campaign = await addCampaign(testContext, SYSTEM_USER, { name: 'Rule test campaign' });
      const incident = await addIncident(testContext, SYSTEM_USER, { name: 'Rule test incident' });
      const group = await addThreatActorGroup(testContext, SYSTEM_USER, { name: 'Rule test threat actor group' });
      const individual = await addThreatActorIndividual(testContext, SYSTEM_USER, { name: 'Rule test threat actor individual' });
      const organization = await addOrganization(testContext, SYSTEM_USER, { name: 'Rule test organization' });
      const country = await addCountry(testContext, SYSTEM_USER, { name: 'Rule test country' });
      // Intrusion Set attributed to Group, Group located at Country
      const isAttributedToGroup = await createRelation(testContext, SYSTEM_USER, {
        fromId: intrusionSet.id,
        toId: group.id,
        relationship_type: RELATION_ATTRIBUTED_TO,
        objectMarking: [TLP_CLEAR_ID],
      });
      const groupLocatedAtCountry = await createRelation(testContext, SYSTEM_USER, {
        fromId: group.id,
        toId: country.id,
        relationship_type: RELATION_LOCATED_AT,
      });
      // Group attributed to Organization, Organization located at Country: must not be propagated
      await createRelation(testContext, SYSTEM_USER, { fromId: group.id, toId: organization.id, relationship_type: RELATION_ATTRIBUTED_TO });
      await createRelation(testContext, SYSTEM_USER, { fromId: organization.id, toId: country.id, relationship_type: RELATION_LOCATED_AT });
      // ---- Existing knowledge (US.3.2)
      expect((await getInferences(RELATION_ORIGINATES_FROM)).length).toBe(0);
      await activateRule(AttributionOriginRule.id);
      const afterActivation = await getInferences(RELATION_ORIGINATES_FROM);
      expect(afterActivation.length).toBe(1);
      const isOriginatesFromCountry = await inferenceLookup(afterActivation, intrusionSet.standard_id, country.standard_id, RELATION_ORIGINATES_FROM);
      expect(isOriginatesFromCountry).not.toBeNull();
      expect(isOriginatesFromCountry[RULE].length).toBe(1);
      // Other entity types ignored (US.3.5)
      expect(await inferenceLookup(afterActivation, group.standard_id, country.standard_id, RELATION_ORIGINATES_FROM)).toBeNull();
      // ---- New knowledge, "located-at" last (US.3.3)
      await createRelation(testContext, SYSTEM_USER, { fromId: campaign.id, toId: individual.id, relationship_type: RELATION_ATTRIBUTED_TO });
      await createRelation(testContext, SYSTEM_USER, { fromId: individual.id, toId: country.id, relationship_type: RELATION_LOCATED_AT });
      // ---- Incidents, "attributed-to" last (US.3.4)
      await createRelation(testContext, SYSTEM_USER, { fromId: incident.id, toId: group.id, relationship_type: RELATION_ATTRIBUTED_TO });
      await wait(TEN_SECONDS);
      const afterLive = await getInferences(RELATION_ORIGINATES_FROM);
      expect(afterLive.length).toBe(3);
      expect(await inferenceLookup(afterLive, campaign.standard_id, country.standard_id, RELATION_ORIGINATES_FROM)).not.toBeNull();
      expect(await inferenceLookup(afterLive, incident.standard_id, country.standard_id, RELATION_ORIGINATES_FROM)).not.toBeNull();
      // ---- Attribution changes (US.3.6)
      await internalDeleteElementById(testContext, SYSTEM_USER, isAttributedToGroup.internal_id, RELATION_ATTRIBUTED_TO);
      await wait(TEN_SECONDS);
      const afterAttributionRemoval = await getInferences(RELATION_ORIGINATES_FROM);
      expect(afterAttributionRemoval.length).toBe(2);
      expect(await inferenceLookup(afterAttributionRemoval, intrusionSet.standard_id, country.standard_id, RELATION_ORIGINATES_FROM)).toBeNull();
      await internalDeleteElementById(testContext, SYSTEM_USER, groupLocatedAtCountry.internal_id, RELATION_LOCATED_AT);
      await wait(TEN_SECONDS);
      const afterLocationRemoval = await getInferences(RELATION_ORIGINATES_FROM);
      expect(afterLocationRemoval.length).toBe(1);
      expect(await inferenceLookup(afterLocationRemoval, incident.standard_id, country.standard_id, RELATION_ORIGINATES_FROM)).toBeNull();
      // ---- Deactivation (US.3.8)
      await disableRule(AttributionOriginRule.id);
      expect((await getInferences(RELATION_ORIGINATES_FROM)).length).toBe(0);
      // ---- Clean
      await internalDeleteElementById(testContext, SYSTEM_USER, intrusionSet.internal_id, ENTITY_TYPE_INTRUSION_SET);
      await internalDeleteElementById(testContext, SYSTEM_USER, campaign.internal_id, ENTITY_TYPE_CAMPAIGN);
      await internalDeleteElementById(testContext, SYSTEM_USER, incident.internal_id, ENTITY_TYPE_INCIDENT);
      await internalDeleteElementById(testContext, SYSTEM_USER, group.internal_id, ENTITY_TYPE_THREAT_ACTOR_GROUP);
      await internalDeleteElementById(testContext, SYSTEM_USER, individual.internal_id, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL);
      await internalDeleteElementById(testContext, SYSTEM_USER, organization.internal_id, ENTITY_TYPE_IDENTITY_ORGANIZATION);
      await internalDeleteElementById(testContext, SYSTEM_USER, country.internal_id, ENTITY_TYPE_LOCATION_COUNTRY);
    },
    FIVE_MINUTES,
  );
});
