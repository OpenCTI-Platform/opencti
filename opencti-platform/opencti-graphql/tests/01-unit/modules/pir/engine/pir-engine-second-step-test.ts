import { describe, expect, it } from 'vitest';
import { FilterMode, FilterOperator, type FilterGroup } from '../../../../../src/generated/graphql';
import {
  changedOtherEndSources,
  dynamicFilterEndTypes,
  findDeeperCondition,
  hasDynamicRegardingOfWithCondition,
  hasRegardingOfWithCondition,
  isContainerTrigger,
  type OtherEndReach,
  readOtherEndReaches,
  readEntityToFlagTriggers,
  type SecondStepTrigger,
  triggeredEnds,
} from '../../../../../src/modules/pir/engine/pir-engine-second-step';
import { prepareBatch } from '../../../../../src/modules/pir/engine/pir-engine-batch';
import type { BatchElement, Candidate } from '../../../../../src/modules/pir/engine/pir-engine-types';
import {
  buildAndFilterGroup,
  buildEntityStix,
  buildEvent,
  buildFilterGroup,
  buildRelationshipStix,
  buildRule,
  buildSightingStix,
  buildUpdateEvent,
  type FixtureElement,
  INTRUSION_SET,
  MALWARE,
  REPORT,
  SECTOR,
} from './pir-engine-fixtures';

const EU = 'europe-internal-id';
const ASIA = 'asia-internal-id';
const X = 'x-internal-id';
const L = 'label-internal-id';

// An empty filter group: no condition.
const EMPTY_GROUP: FilterGroup = {
  mode: FilterMode.And,
  filters: [],
  filterGroups: [],
};

/**
 * Build the values of a regardingOf filter.
 *
 * @param relationshipTypes The relationship types.
 * @param ids The ids of the related entities.
 * @returns The regardingOf values.
 */
const regardingOf = (relationshipTypes: string[], ids: string[] = []) => [
  { key: 'relationship_type', values: relationshipTypes },
  ...(ids.length > 0 ? [{ key: 'id', values: ids }] : []),
];

/**
 * Build the values of a dynamicRegardingOf filter.
 *
 * @param relationshipTypes The relationship types.
 * @param dynamic The filter group of the related entity.
 * @returns The dynamicRegardingOf values.
 */
const dynamicRegardingOf = (relationshipTypes: string[], dynamic: FilterGroup = EMPTY_GROUP) => [
  { key: 'relationship_type', values: relationshipTypes },
  { key: 'dynamic', values: [dynamic] },
];

// A Threat-Actor-Group that targets Europe.
const ACTOR_TARGETS_EU = buildAndFilterGroup([
  ['entity_type', ['Threat-Actor-Group']],
  ['regardingOf', regardingOf(['targets'], [EU])],
]);

describe('Pir engine: dynamicFilterEndTypes()', () => {
  it('a dynamic group without filters list reads as any type', () => {
    const group = {
      mode: FilterMode.And,
      filterGroups: [],
    } as unknown as FilterGroup;

    expect(dynamicFilterEndTypes({
      key: ['dynamicFrom'],
      values: [group],
    })).toBeNull();
  });

  it('an OR dynamic group without filterGroups list reads its single entity_type', () => {
    const group = {
      mode: FilterMode.Or,
      filters: [{
        key: ['entity_type'],
        values: ['Threat-Actor-Group'],
      }],
    } as unknown as FilterGroup;

    expect(dynamicFilterEndTypes({
      key: ['dynamicFrom'],
      values: [group],
    })).toEqual(['Threat-Actor-Group']);
  });

  it('a negated dynamic filter reads as any type', () => {
    expect(dynamicFilterEndTypes({
      key: ['dynamicFrom'],
      values: [ACTOR_TARGETS_EU],
      operator: FilterOperator.NotEq,
    })).toBeNull();
  });

  it('an AND of dynamic groups reads the types of the first group restricting them', () => {
    const anyType = buildAndFilterGroup([['objectLabel', [L]]]);
    const intrusionSets = buildAndFilterGroup([['entity_type', ['Intrusion-Set']]]);

    expect(dynamicFilterEndTypes({
      key: ['dynamicFrom'],
      values: [anyType, intrusionSets],
      mode: FilterMode.And,
    })).toEqual(['Intrusion-Set']);
    expect(dynamicFilterEndTypes({
      key: ['dynamicFrom'],
      values: [anyType, anyType],
      mode: FilterMode.And,
    })).toBeNull();
  });
});

describe('Pir engine: readOtherEndReaches()', () => {
  it('relationship rule: dynamicFrom with a regardingOf gives a trigger with its ids', () => {
    const rule = buildRule(
      'relationship',
      buildAndFilterGroup([['entity_type', ['uses']], ['dynamicFrom', [ACTOR_TARGETS_EU]]]),
      'to',
    );

    expect(readOtherEndReaches(rule, 'to')).toEqual([{
      end: 'from',
      otherEndTypes: ['Threat-Actor-Group'],
      triggers: [{ relationshipTypes: ['targets'], ids: [EU] }],
    }]);
  });

  it('relationship rule: a regardingOf without ids gives a trigger without ids', () => {
    const actor = buildAndFilterGroup([['entity_type', ['Threat-Actor-Group']], ['regardingOf', regardingOf(['targets'])]]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(readOtherEndReaches(rule, 'to')[0].triggers).toEqual([{ relationshipTypes: ['targets'], ids: [] }]);
  });

  it('relationship rule: a negated regardingOf gives the same trigger', () => {
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['regardingOf', regardingOf(['targets'], [EU]), FilterOperator.NotEq],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(readOtherEndReaches(rule, 'to')[0].triggers).toEqual([{ relationshipTypes: ['targets'], ids: [EU] }]);
  });

  it('relationship rule: an objectLabel in a nested filter group gives no trigger', () => {
    const actor = {
      mode: FilterMode.And,
      filters: [
        {
          key: ['entity_type'],
          values: ['Threat-Actor-Group'],
          operator: FilterOperator.Eq,
          mode: FilterMode.Or,
        },
        {
          key: ['dynamicRegardingOf'],
          values: dynamicRegardingOf(['targets']),
          operator: FilterOperator.Eq,
          mode: FilterMode.Or,
        },
      ],
      filterGroups: [buildFilterGroup('objectLabel', [L])],
    } as FilterGroup;
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(readOtherEndReaches(rule, 'to')[0].triggers).toEqual([{ relationshipTypes: ['targets'], ids: [] }]);
  });

  it('relationship rule: nothing is read from inside a nested dynamic group', () => {
    const insideDynamic = buildAndFilterGroup([['regardingOf', regardingOf(['uses'], [X])]]);
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['dynamicRegardingOf', dynamicRegardingOf(['targets'], insideDynamic)],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(readOtherEndReaches(rule, 'to')[0].triggers).toEqual([{ relationshipTypes: ['targets'], ids: [] }]);
  });

  it('relationship rule: a dynamicRegardingOf with an empty dynamic group gives a trigger without ids', () => {
    const actor = buildAndFilterGroup([['entity_type', ['Threat-Actor-Group']], ['dynamicRegardingOf', dynamicRegardingOf(['targets'])]]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(readOtherEndReaches(rule, 'to')[0].triggers).toEqual([{ relationshipTypes: ['targets'], ids: [] }]);
  });

  it('relationship rule: regardingOf filters through AND / OR groups give one trigger each', () => {
    const actor: FilterGroup = {
      mode: FilterMode.And,
      filters: [{ key: ['entity_type'], values: ['Threat-Actor-Group'], operator: FilterOperator.Eq, mode: FilterMode.Or }],
      filterGroups: [{
        mode: FilterMode.Or,
        filters: [
          { key: ['regardingOf'], values: regardingOf(['targets'], [EU]), operator: FilterOperator.Eq, mode: FilterMode.Or },
          { key: ['regardingOf'], values: regardingOf(['targets'], [ASIA]), operator: FilterOperator.Eq, mode: FilterMode.Or },
        ],
        filterGroups: [],
      }],
    };
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(readOtherEndReaches(rule, 'to')[0].triggers).toEqual([
      { relationshipTypes: ['targets'], ids: [EU] },
      { relationshipTypes: ['targets'], ids: [ASIA] },
    ]);
  });

  it('relationship rule: a dynamic filter without relationship condition gives a reach without trigger', () => {
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [buildFilterGroup('entity_type', ['Threat-Actor-Group'])]), 'to');

    expect(readOtherEndReaches(rule, 'to')).toEqual([{
      end: 'from',
      otherEndTypes: ['Threat-Actor-Group'],
      triggers: [],
    }]);
  });

  it('relationship rule: the relationship side defaults to the relationship side of the rule', () => {
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [ACTOR_TARGETS_EU]), 'to');

    expect(readOtherEndReaches(rule)).toEqual(readOtherEndReaches(rule, 'to'));
  });

  it('entity rule: dynamicRegardingOf with an empty dynamic group reads nothing of the related entity', () => {
    const rule = buildRule('entity', buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets'])));

    expect(readOtherEndReaches(rule)).toEqual([]);
  });

  it('entity rule: a dynamicRegardingOf with a condition (refused, stored before) gives no reach', () => {
    const rule = buildRule('entity', buildFilterGroup('dynamicRegardingOf', [
      ...dynamicRegardingOf(['targets'], ACTOR_TARGETS_EU),
      { key: 'direction_forced', values: [true] },
      { key: 'direction_reverse', values: [false] },
    ]));

    expect(readOtherEndReaches(rule)).toEqual([]);
  });

  it('relationship rule: the relationship side dynamic group gives triggers on the entity to flag and no reach', () => {
    const vulnerability = buildAndFilterGroup([['entity_type', ['Vulnerability']], ['regardingOf', regardingOf(['has'], [X])]]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicTo', [vulnerability]), 'to');

    expect(readEntityToFlagTriggers(rule)).toEqual([{ relationshipTypes: ['has'], ids: [X] }]);
    expect(readOtherEndReaches(rule, 'to')).toEqual([]);
  });
});

describe('Pir engine: findDeeperCondition()', () => {
  it('dynamicTo inside dynamicFrom is deeper', () => {
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['dynamicTo', [buildFilterGroup('entity_type', ['Country'])]],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(findDeeperCondition(rule)).toEqual({ inner: 'dynamicTo', outer: 'dynamicFrom' });
  });

  it('dynamicFrom in an OR group inside dynamicTo is deeper', () => {
    const vulnerability: FilterGroup = {
      mode: FilterMode.And,
      filters: [],
      filterGroups: [{
        mode: FilterMode.Or,
        filters: [
          { key: ['entity_type'], values: ['Vulnerability'], operator: FilterOperator.Eq, mode: FilterMode.Or },
          { key: ['dynamicFrom'], values: [buildFilterGroup('entity_type', ['Malware'])] as unknown as string[], operator: FilterOperator.Eq, mode: FilterMode.Or },
        ],
        filterGroups: [],
      }],
    };
    const rule = buildRule('relationship', buildFilterGroup('dynamicTo', [vulnerability]), 'to');

    expect(findDeeperCondition(rule)).toEqual({ inner: 'dynamicFrom', outer: 'dynamicTo' });
  });

  it('a regardingOf or dynamicRegardingOf with a condition is left to the other refusals', () => {
    const regardingOfActor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['regardingOf', [...regardingOf(['targets']), { key: 'dynamic', values: [buildFilterGroup('entity_type', ['Region'])] }]],
    ]);
    const dynamicRegardingOfActor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['dynamicRegardingOf', dynamicRegardingOf(['targets'], buildFilterGroup('objectLabel', [L]))],
    ]);
    const rules = [
      buildRule('relationship', buildFilterGroup('dynamicFrom', [regardingOfActor]), 'to'),
      buildRule('relationship', buildFilterGroup('dynamicFrom', [dynamicRegardingOfActor]), 'to'),
      buildRule('entity', buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets'], dynamicRegardingOfActor))),
      buildRule('entity', buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets'], ACTOR_TARGETS_EU))),
    ];

    rules.forEach((rule) => expect(findDeeperCondition(rule)).toBeNull());
  });

  it('every allowed shape has no deeper condition', () => {
    const actorTargets = buildAndFilterGroup([['entity_type', ['Threat-Actor-Group']], ['regardingOf', regardingOf(['targets'])]]);
    const actorNotEu = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['regardingOf', regardingOf(['targets'], [EU]), FilterOperator.NotEq],
    ]);
    const actorDynamic = buildAndFilterGroup([['entity_type', ['Threat-Actor-Group']], ['dynamicRegardingOf', dynamicRegardingOf(['targets'])]]);
    const vulnerability = buildAndFilterGroup([['entity_type', ['Vulnerability']], ['regardingOf', regardingOf(['has'], [X])]]);
    const rules = [
      buildRule('relationship', buildAndFilterGroup([['entity_type', ['uses']], ['dynamicFrom', [ACTOR_TARGETS_EU]]]), 'to'),
      buildRule('relationship', buildFilterGroup('dynamicFrom', [actorTargets]), 'to'),
      buildRule('relationship', buildFilterGroup('dynamicFrom', [actorNotEu]), 'to'),
      buildRule('relationship', buildFilterGroup('dynamicFrom', [actorDynamic]), 'to'),
      buildRule('entity', buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets']))),
      buildRule('relationship', buildFilterGroup('dynamicTo', [vulnerability]), 'to'),
    ];

    rules.forEach((rule) => expect(findDeeperCondition(rule)).toBeNull());
  });
});

describe('Pir engine: hasRegardingOfWithCondition() and hasDynamicRegardingOfWithCondition()', () => {
  const regardingOfWithCondition = [
    ...regardingOf(['targets']),
    { key: 'dynamic', values: [buildFilterGroup('objectLabel', [L])] },
  ];

  it('regardingOf carrying a dynamic sub-value is found, at the top level and inside a dynamic group', () => {
    const top = buildFilterGroup('regardingOf', regardingOfWithCondition);
    const inside = buildFilterGroup('dynamicFrom', [buildAndFilterGroup([['regardingOf', regardingOfWithCondition]])]);

    expect(hasRegardingOfWithCondition(top)).toBe(true);
    expect(hasRegardingOfWithCondition(inside)).toBe(true);
    expect(hasDynamicRegardingOfWithCondition(top)).toBe(false);
  });

  it('regardingOf with ids only is not a condition on the related entity', () => {
    const group = buildFilterGroup('regardingOf', regardingOf(['targets'], [EU]));

    expect(hasRegardingOfWithCondition(group)).toBe(false);
  });

  it('dynamicRegardingOf with a condition is found, at the top level and inside a dynamic group', () => {
    const top = buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets'], ACTOR_TARGETS_EU));
    const inside = buildFilterGroup('dynamicTo', [buildAndFilterGroup([
      ['dynamicRegardingOf', dynamicRegardingOf(['has'], buildFilterGroup('entity_type', ['Software']))],
    ])]);

    expect(hasDynamicRegardingOfWithCondition(top)).toBe(true);
    expect(hasDynamicRegardingOfWithCondition(inside)).toBe(true);
    expect(hasRegardingOfWithCondition(top)).toBe(false);
  });

  it('dynamicRegardingOf with an empty or missing dynamic group is accepted', () => {
    const empty = buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets']));
    const missing = buildFilterGroup('dynamicRegardingOf', [{ key: 'relationship_type', values: ['targets'] }]);

    expect(hasDynamicRegardingOfWithCondition(empty)).toBe(false);
    expect(hasDynamicRegardingOfWithCondition(missing)).toBe(false);
  });
});

/**
 * Build the candidate of a fixture element.
 *
 * @param element The fixture element.
 * @returns The candidate, with its standard id.
 */
const toCandidate = (element: FixtureElement): Candidate => ({
  id: element.id,
  entityType: element.type,
  standardId: element.standardId,
});

/**
 * Build the batch element of a created relationship.
 *
 * @param relationshipType The relationship type.
 * @param from The source.
 * @param to The target.
 * @returns The relationship element.
 */
const relationshipElement = (relationshipType: string, from: FixtureElement, to: FixtureElement): BatchElement => {
  const stix = buildRelationshipStix(
    `${from.id}-${relationshipType}-${to.id}`,
    relationshipType,
    from,
    to,
  );
  const [element] = prepareBatch([buildEvent('create', stix)]);

  return element;
};

/**
 * Build a trigger.
 *
 * @param relationshipTypes The relationship types, none for any type.
 * @param ids The ids, none for any entity.
 * @returns The trigger.
 */
const trigger = (relationshipTypes: string[], ids: string[] = []): SecondStepTrigger => ({
  relationshipTypes,
  ids,
});

/**
 * Build the reach of a relationship rule reading intrusion sets on its source end.
 *
 * @param triggers The triggers of the reach.
 * @returns The reach.
 */
const intrusionSetReach = (triggers: SecondStepTrigger[]): OtherEndReach => ({
  end: 'from',
  otherEndTypes: [INTRUSION_SET.type],
  triggers,
});

describe('Pir engine: triggeredEnds()', () => {
  const targets = relationshipElement('targets', INTRUSION_SET, SECTOR);

  it('a trigger without ids gives both ends', () => {
    expect(triggeredEnds(trigger(['targets']), targets)).toEqual([toCandidate(INTRUSION_SET), toCandidate(SECTOR)]);
  });

  it('a trigger naming an end by internal id gives the opposite end', () => {
    expect(triggeredEnds(trigger(['targets'], [SECTOR.id]), targets)).toEqual([toCandidate(INTRUSION_SET)]);
  });

  it('a trigger naming an end by standard id gives the opposite end', () => {
    expect(triggeredEnds(trigger(['targets'], [SECTOR.standardId]), targets)).toEqual([toCandidate(INTRUSION_SET)]);
    expect(triggeredEnds(trigger(['targets'], [INTRUSION_SET.standardId]), targets)).toEqual([toCandidate(SECTOR)]);
  });

  it('a trigger naming no end of the relationship gives nothing', () => {
    expect(triggeredEnds(trigger(['targets'], [MALWARE.id]), targets)).toEqual([]);
  });

  it('a trigger of another relationship type gives nothing', () => {
    expect(triggeredEnds(trigger(['uses']), targets)).toEqual([]);
  });

  it('a trigger of an abstract relationship type fires on its concrete types', () => {
    expect(triggeredEnds(trigger(['stix-core-relationship'], [SECTOR.id]), targets)).toEqual([toCandidate(INTRUSION_SET)]);
  });

  it('a trigger without relationship type fires on any relationship type', () => {
    expect(triggeredEnds(trigger([], [SECTOR.id]), targets)).toEqual([toCandidate(INTRUSION_SET)]);
  });

  it('a deleted relationship gives its ends too', () => {
    const stix = buildRelationshipStix('deleted-targets-internal-id', 'targets', INTRUSION_SET, SECTOR);
    const [deleted] = prepareBatch([buildEvent('delete', stix)]);

    expect(deleted.deleted).toBe(true);
    expect(triggeredEnds(trigger(['targets'], [SECTOR.id]), deleted)).toEqual([toCandidate(INTRUSION_SET)]);
  });

  it('a relationship with an unknown end gives nothing', () => {
    const withoutTarget: BatchElement = {
      ...targets,
      toId: undefined,
    };

    expect(triggeredEnds(trigger(['targets']), withoutTarget)).toEqual([]);
  });

  it('sighting: the ends are what was sighted and where, with their standard ids', () => {
    const [sighting] = prepareBatch([buildEvent('create', buildSightingStix('sighting-internal-id', MALWARE, SECTOR, false))]);

    expect(triggeredEnds(trigger(['stix-sighting-relationship'], [SECTOR.standardId]), sighting)).toEqual([toCandidate(MALWARE)]);
    expect(triggeredEnds(trigger(['stix-sighting-relationship'], [MALWARE.standardId]), sighting)).toEqual([toCandidate(SECTOR)]);
  });
});

describe('Pir engine: isContainerTrigger()', () => {
  const [report] = prepareBatch([buildEvent('create', buildEntityStix(REPORT, { object_refs: [INTRUSION_SET.standardId] }))]);

  it('an object trigger naming the container, by internal or standard id, reads its membership', () => {
    expect(isContainerTrigger(trigger(['object'], [REPORT.id]), report)).toBe(true);
    expect(isContainerTrigger(trigger(['object'], [REPORT.standardId]), report)).toBe(true);
  });

  it('an object trigger without ids reads the membership of any container', () => {
    expect(isContainerTrigger(trigger(['object']), report)).toBe(true);
  });

  it('a trigger without relationship type reads the membership too', () => {
    expect(isContainerTrigger(trigger([], [REPORT.id]), report)).toBe(true);
  });

  it('a trigger naming another container, or of another relationship type, does not', () => {
    expect(isContainerTrigger(trigger(['object'], [SECTOR.id]), report)).toBe(false);
    expect(isContainerTrigger(trigger(['targets'], [REPORT.id]), report)).toBe(false);
  });
});

describe('Pir engine: changedOtherEndSources()', () => {
  it('keeps the triggered ends whose type fits the reach, with the element that changed them', () => {
    const intrusionSetTargets = relationshipElement('targets', INTRUSION_SET, SECTOR);
    const malwareTargets = relationshipElement('targets', MALWARE, SECTOR);
    const reach = intrusionSetReach([trigger(['targets'], [SECTOR.id])]);

    const changed = changedOtherEndSources(reach, [malwareTargets, intrusionSetTargets], new Map());

    // The malware is a triggered end too, dropped by the type filter.
    expect([...changed.entries()]).toEqual([[INTRUSION_SET.id, {
      candidate: toCandidate(INTRUSION_SET),
      element: intrusionSetTargets,
    }]]);
  });

  it('an end changed by several elements is kept once, with the first element', () => {
    const first = relationshipElement('targets', INTRUSION_SET, SECTOR);
    const second = relationshipElement('targets', INTRUSION_SET, MALWARE);
    const reach = intrusionSetReach([trigger(['targets'])]);

    const changed = changedOtherEndSources(reach, [first, second], new Map());

    expect(changed.size).toBe(1);
    expect(changed.get(INTRUSION_SET.id)?.element).toBe(first);
  });

  it('an entity element changes no other end', () => {
    const [intrusionSet] = prepareBatch([buildEvent('update', buildEntityStix(INTRUSION_SET))]);

    expect(changedOtherEndSources(intrusionSetReach([trigger([])]), [intrusionSet], new Map()).size).toBe(0);
  });

  it('a deleted container changes its resolved objects, unresolved ones and the container itself skipped', () => {
    const reportStix = buildEntityStix(REPORT, { object_refs: [INTRUSION_SET.standardId, MALWARE.standardId, REPORT.standardId] });
    const [report] = prepareBatch([buildEvent('delete', reportStix)]);
    const containerObjects = new Map([
      [INTRUSION_SET.standardId, toCandidate(INTRUSION_SET)],
      [REPORT.standardId, toCandidate(REPORT)],
    ]);
    const reach: OtherEndReach = {
      ...intrusionSetReach([trigger(['object'], [REPORT.id])]),
      otherEndTypes: null,
    };

    expect(report.deleted).toBe(true);
    expect([...changedOtherEndSources(reach, [report], containerObjects).entries()]).toEqual([[INTRUSION_SET.id, {
      candidate: toCandidate(INTRUSION_SET),
      element: report,
    }]]);
  });

  it('an attribute-only update of a container the trigger names changes no end', () => {
    const previous = buildEntityStix(
      REPORT,
      {
        description: 'before',
        object_refs: [INTRUSION_SET.standardId],
      },
    );
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [INTRUSION_SET.standardId],
      },
    );
    const [report] = prepareBatch([buildUpdateEvent(previous, current)]);
    const containerObjects = new Map([[INTRUSION_SET.standardId, toCandidate(INTRUSION_SET)]]);

    expect(report.attributesChanged).toBe(true);
    expect(changedOtherEndSources(intrusionSetReach([trigger(['object'], [REPORT.id])]), [report], containerObjects).size).toBe(0);
  });

  it('an update of a container the trigger names changes only the objects it added or removed', () => {
    const previous = buildEntityStix(
      REPORT,
      {
        description: 'before',
        object_refs: [INTRUSION_SET.standardId],
      },
    );
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [MALWARE.standardId],
      },
    );
    const [report] = prepareBatch([buildUpdateEvent(previous, current)]);
    const containerObjects = new Map([
      [INTRUSION_SET.standardId, toCandidate(INTRUSION_SET)],
      [MALWARE.standardId, toCandidate(MALWARE)],
      [SECTOR.standardId, toCandidate(SECTOR)],
    ]);
    const reach: OtherEndReach = {
      ...intrusionSetReach([trigger(['object'])]),
      otherEndTypes: null,
    };

    expect([...changedOtherEndSources(reach, [report], containerObjects).keys()].sort()).toEqual([INTRUSION_SET.id, MALWARE.id].sort());
  });

  it('a container the trigger does not name changes nothing', () => {
    const [report] = prepareBatch([buildEvent('create', buildEntityStix(REPORT, { object_refs: [INTRUSION_SET.standardId] }))]);
    const containerObjects = new Map([[INTRUSION_SET.standardId, toCandidate(INTRUSION_SET)]]);

    expect(changedOtherEndSources(intrusionSetReach([trigger(['object'], [SECTOR.id])]), [report], containerObjects).size).toBe(0);
  });
});
