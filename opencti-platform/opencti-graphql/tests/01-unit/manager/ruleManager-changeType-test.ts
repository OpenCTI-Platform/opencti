import { describe, expect, it } from 'vitest';
import { ruleMergeHandler, rulesImpactedByEndTypeChange } from '../../../src/manager/ruleManager';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { EVENT_TYPE_DELETE, EVENT_TYPE_MERGE, EVENT_TYPE_UPDATE } from '../../../src/database/utils';
import type { MergeEvent } from '../../../src/types/event';
import type { RuleRuntime } from '../../../src/types/rules';
import { ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL } from '../../../src/schema/stixDomainObject';
import { RELATION_INDICATES, RELATION_USES } from '../../../src/schema/stixCoreRelationship';

const stix = (id: string, type: string) => ({ id: `${type.toLowerCase()}--${id}`, type: type.toLowerCase(), extensions: { [STIX_EXT_OCTI]: { id, type } } });

const mergeEvent = (target: ReturnType<typeof stix>, sources: Array<ReturnType<typeof stix>>) => ({
  version: '4',
  type: EVENT_TYPE_MERGE,
  scope: 'external',
  message: 'merge',
  origin: {},
  data: target,
  context: { patch: [], reverse_patch: [], sources },
}) as unknown as MergeEvent;

describe('RFC-OCTI-0013/TST-003 Rule manager: merge events', () => {
  it('deletes the merged sources', async () => {
    const events = await ruleMergeHandler(mergeEvent(stix('target', ENTITY_TYPE_MALWARE), [stix('source', ENTITY_TYPE_MALWARE)]));
    expect(events.map((e) => e.type)).toEqual([EVENT_TYPE_DELETE, EVENT_TYPE_UPDATE]);
  });

  it('does not delete an entity changed in place, published as a merge of its previous identity', async () => {
    const events = await ruleMergeHandler(mergeEvent(stix('same', ENTITY_TYPE_TOOL), [stix('same', ENTITY_TYPE_MALWARE)]));
    expect(events.map((e) => e.type)).toEqual([EVENT_TYPE_UPDATE]);
  });
});

describe('RFC-OCTI-0013/TST-003 Rule manager: rules impacted when an end of a relation changes type', () => {
  // Same shape as indicate_sighted: "indicates" relations towards some threat types only
  const rule = {
    id: 'test_rule',
    scopes: [{ filters: { types: [RELATION_INDICATES], toTypes: [ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET] }, attributes: [] }],
  } as unknown as RuleRuntime;
  const indicates = { relationshipType: RELATION_INDICATES, side: 'to' as const, otherType: ENTITY_TYPE_CAMPAIGN };

  it('cleans when the relation no longer matches', () => {
    const { toClean, toApply } = rulesImpactedByEndTypeChange([rule], indicates, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL);
    expect(toClean).toEqual([rule]);
    expect(toApply).toEqual([]);
  });

  it('applies when the relation now matches', () => {
    const { toClean, toApply } = rulesImpactedByEndTypeChange([rule], indicates, ENTITY_TYPE_TOOL, ENTITY_TYPE_MALWARE);
    expect(toClean).toEqual([]);
    expect(toApply).toEqual([rule]);
  });

  it('does nothing when both types match, or when the rule does not filter on this relation', () => {
    expect(rulesImpactedByEndTypeChange([rule], indicates, ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET)).toEqual({ toClean: [], toApply: [] });
    const uses = { relationshipType: RELATION_USES, side: 'from' as const, otherType: ENTITY_TYPE_CAMPAIGN };
    expect(rulesImpactedByEndTypeChange([rule], uses, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL)).toEqual({ toClean: [], toApply: [] });
  });
});
