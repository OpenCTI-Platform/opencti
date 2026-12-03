import { describe, expect, it } from 'vitest';
import { FilterMode, FilterOperator, type FilterGroup } from '../../../../../src/generated/graphql';
import {
  dynamicFilterEndTypes,
  findDeeperCondition,
  hasDynamicRegardingOfWithCondition,
  hasRegardingOfWithCondition,
  readOtherEndReaches,
  readSubjectTriggers,
} from '../../../../../src/modules/pir/engine/pir-engine-second-step';
import { buildAndFilterGroup, buildFilterGroup, buildRule } from './pir-engine-fixtures';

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
});

describe('Pir engine: readOtherEndReaches()', () => {
  it('relationship rule: dynamicFrom with a regardingOf gives a trigger with its ids', () => {
    const rule = buildRule(
      'relationship',
      buildAndFilterGroup([['entity_type', ['uses']], ['dynamicFrom', [ACTOR_TARGETS_EU]]]),
      'to',
    );

    expect(readOtherEndReaches(rule, 'to')).toEqual([{
      kind: 'relationship-rule',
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
      kind: 'relationship-rule',
      end: 'from',
      otherEndTypes: ['Threat-Actor-Group'],
      triggers: [],
    }]);
  });

  it('relationship rule: the subject side defaults to the subject side of the rule', () => {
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

  it('relationship rule: the subject side dynamic group gives subject triggers and no reach', () => {
    const vulnerability = buildAndFilterGroup([['entity_type', ['Vulnerability']], ['regardingOf', regardingOf(['has'], [X])]]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicTo', [vulnerability]), 'to');

    expect(readSubjectTriggers(rule)).toEqual([{ relationshipTypes: ['has'], ids: [X] }]);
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
