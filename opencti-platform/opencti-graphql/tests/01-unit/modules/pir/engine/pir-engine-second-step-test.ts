import { describe, expect, it } from 'vitest';
import { FilterMode, FilterOperator, type FilterGroup } from '../../../../../src/generated/graphql';
import { findDeeperCondition, readOtherEndReaches, readSubjectTriggers } from '../../../../../src/modules/pir/engine/pir-engine-second-step';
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
  it('dynamicRegardingOf with a non-empty dynamic group inside dynamicFrom is deeper', () => {
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['dynamicRegardingOf', dynamicRegardingOf(['targets'], buildFilterGroup('objectLabel', [L]))],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(findDeeperCondition(rule)).toEqual({ inner: 'dynamicRegardingOf', outer: 'dynamicFrom' });
  });

  it('dynamicTo inside dynamicFrom is deeper', () => {
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['dynamicTo', [buildFilterGroup('entity_type', ['Country'])]],
    ]);
    const rule = buildRule('relationship', buildFilterGroup('dynamicFrom', [actor]), 'to');

    expect(findDeeperCondition(rule)).toEqual({ inner: 'dynamicTo', outer: 'dynamicFrom' });
  });

  it('dynamicRegardingOf with a non-empty dynamic group inside dynamicRegardingOf is deeper', () => {
    const malware = buildFilterGroup('entity_type', ['Malware']);
    const actor = buildAndFilterGroup([
      ['entity_type', ['Threat-Actor-Group']],
      ['dynamicRegardingOf', dynamicRegardingOf(['uses'], malware)],
    ]);
    const rule = buildRule('entity', buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets'], actor)));

    expect(findDeeperCondition(rule)).toEqual({ inner: 'dynamicRegardingOf', outer: 'dynamicRegardingOf' });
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
      buildRule('entity', buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf(['targets'], ACTOR_TARGETS_EU))),
      buildRule('relationship', buildFilterGroup('dynamicTo', [vulnerability]), 'to'),
    ];

    rules.forEach((rule) => expect(findDeeperCondition(rule)).toBeNull());
  });
});
