import { describe, expect, it } from 'vitest';
import { SYSTEM_USER } from '../../src/utils/access';
import { createRelation, internalDeleteElementById } from '../../src/database/middleware';
import { RELATION_SUBNARRATIVE_OF, RELATION_USES } from '../../src/schema/stixCoreRelationship';
import { RULE_PREFIX } from '../../src/schema/general';
import { ENTITY_TYPE_INCIDENT } from '../../src/schema/stixDomainObject';
import { ENTITY_TYPE_NARRATIVE } from '../../src/modules/narrative/narrative-types';
import { ENTITY_TYPE_CHANNEL } from '../../src/modules/channel/channel-types';
import { addNarrative } from '../../src/modules/narrative/narrative-domain';
import { addChannel } from '../../src/modules/channel/channel-domain';
import { addIncident } from '../../src/domain/incident';
import ParentNarrativeUseRule from '../../src/rules/parent-narrative-use/ParentNarrativeUseRule';
import { activateRule, disableRule, getInferences, inferenceLookup } from '../utils/rule-utils';
import { FIVE_MINUTES, testContext, TEN_SECONDS } from '../utils/testQuery';
import { wait } from '../../src/database/utils';

const RULE = RULE_PREFIX + ParentNarrativeUseRule.id;
const TLP_CLEAR_ID = 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9';

describe('Usage propagation of parent narratives rule', () => {
  it(
    'Should propagate a narrative usage to every parent narrative',
    async () => {
      // ---- Create the dataset: Narrative B -> subnarrative-of -> Narrative C -> subnarrative-of -> Narrative D
      const incident = await addIncident(testContext, SYSTEM_USER, { name: 'Rule test incident' });
      const channel = await addChannel(testContext, SYSTEM_USER, { name: 'Rule test channel' });
      const narrativeB = await addNarrative(testContext, SYSTEM_USER, { name: 'Rule test narrative B' });
      const narrativeC = await addNarrative(testContext, SYSTEM_USER, { name: 'Rule test narrative C' });
      const narrativeD = await addNarrative(testContext, SYSTEM_USER, { name: 'Rule test narrative D' });
      const bSubOfC = await createRelation(testContext, SYSTEM_USER, {
        fromId: narrativeB.id,
        toId: narrativeC.id,
        relationship_type: RELATION_SUBNARRATIVE_OF,
      });
      await createRelation(testContext, SYSTEM_USER, {
        fromId: narrativeC.id,
        toId: narrativeD.id,
        relationship_type: RELATION_SUBNARRATIVE_OF,
      });
      // Incident uses Narrative B
      await createRelation(testContext, SYSTEM_USER, {
        fromId: incident.id,
        toId: narrativeB.id,
        relationship_type: RELATION_USES,
        objectMarking: [TLP_CLEAR_ID],
      });
      // ---- Existing knowledge and several levels (US.2.2, US.2.4)
      expect((await getInferences(RELATION_USES)).length).toBe(0);
      await activateRule(ParentNarrativeUseRule.id);
      const afterActivation = await getInferences(RELATION_USES);
      expect(afterActivation.length).toBe(2);
      const incidentUsesC = await inferenceLookup(afterActivation, incident.standard_id, narrativeC.standard_id, RELATION_USES);
      expect(incidentUsesC).not.toBeNull();
      expect(incidentUsesC[RULE].length).toBe(1);
      expect(await inferenceLookup(afterActivation, incident.standard_id, narrativeD.standard_id, RELATION_USES)).not.toBeNull();
      // ---- New knowledge, other entity type (US.2.3)
      await createRelation(testContext, SYSTEM_USER, { fromId: channel.id, toId: narrativeB.id, relationship_type: RELATION_USES });
      await wait(TEN_SECONDS);
      const afterLive = await getInferences(RELATION_USES);
      expect(afterLive.length).toBe(4);
      expect(await inferenceLookup(afterLive, channel.standard_id, narrativeC.standard_id, RELATION_USES)).not.toBeNull();
      expect(await inferenceLookup(afterLive, channel.standard_id, narrativeD.standard_id, RELATION_USES)).not.toBeNull();
      // ---- Removal (US.2.5): cutting B -> C removes every usage inferred through it
      await internalDeleteElementById(testContext, SYSTEM_USER, bSubOfC.internal_id, RELATION_SUBNARRATIVE_OF);
      await wait(TEN_SECONDS);
      expect((await getInferences(RELATION_USES)).length).toBe(0);
      // ---- Deactivation (US.2.7)
      await createRelation(testContext, SYSTEM_USER, { fromId: narrativeB.id, toId: narrativeC.id, relationship_type: RELATION_SUBNARRATIVE_OF });
      await wait(TEN_SECONDS);
      expect((await getInferences(RELATION_USES)).length).toBe(4);
      await disableRule(ParentNarrativeUseRule.id);
      expect((await getInferences(RELATION_USES)).length).toBe(0);
      // ---- Clean
      await internalDeleteElementById(testContext, SYSTEM_USER, narrativeB.internal_id, ENTITY_TYPE_NARRATIVE);
      await internalDeleteElementById(testContext, SYSTEM_USER, narrativeC.internal_id, ENTITY_TYPE_NARRATIVE);
      await internalDeleteElementById(testContext, SYSTEM_USER, narrativeD.internal_id, ENTITY_TYPE_NARRATIVE);
      await internalDeleteElementById(testContext, SYSTEM_USER, channel.internal_id, ENTITY_TYPE_CHANNEL);
      await internalDeleteElementById(testContext, SYSTEM_USER, incident.internal_id, ENTITY_TYPE_INCIDENT);
    },
    FIVE_MINUTES,
  );
});
