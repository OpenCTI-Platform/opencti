import { describe, expect, it } from 'vitest';
import {
  type Filter,
  type FilterGroup,
  FilterMode,
  FilterOperator,
  type PirCriterionInput,
  PirRuleKind,
  type PirRuleInput,
  PirRelationshipSide,
  PirType,
} from '../../../../src/generated/graphql';
import { validatePirCriteria } from '../../../../src/modules/pir/pir-validation';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';

/**
 * An internal id, so that no label has to be resolved from the database.
 */
const LABEL_ID = '24b6365f-dd85-4ee3-a28d-bb4b37e1619c';

/**
 * Build one filter.
 *
 * @param key The filter key.
 * @param values The filter values.
 * @returns A filter.
 */
const buildFilter = (key: string, values: string[]): Filter => ({
  key: [key],
  values,
  operator: FilterOperator.Eq,
  mode: FilterMode.Or,
});

/**
 * Build a filter group.
 *
 * @param filters The filters of the group.
 * @param filterGroups The nested groups.
 * @param mode The mode of the group.
 * @returns A filter group.
 */
const buildGroup = (
  filters: Filter[],
  filterGroups: FilterGroup[] = [],
  mode: FilterMode = FilterMode.And,
): FilterGroup => ({
  mode,
  filters,
  filterGroups,
});

/**
 * Build a valid entity rule.
 *
 * @param filters The filters of the rule.
 * @returns An entity rule.
 */
const entityRule = (filters: Filter[] = [buildFilter('objectLabel', [LABEL_ID])]): PirRuleInput => ({
  kind: PirRuleKind.Entity,
  filters: buildGroup(filters),
});

/**
 * Build a valid relationship rule.
 *
 * @param filters The filters of the rule.
 * @param side The relationship side of the rule.
 * @returns A relationship rule.
 */
const relationshipRule = (
  filters: Filter[] = [buildFilter('entity_type', ['targets']), buildFilter('toId', ['id'])],
  side: PirRelationshipSide | undefined = PirRelationshipSide.From,
): PirRuleInput => ({
  kind: PirRuleKind.Relationship,
  relationship_side: side,
  filters: buildGroup(filters),
});

/**
 * Build a valid criterion, overridden by the given fields.
 *
 * @param override The fields to override.
 * @returns A criterion.
 */
const buildCriterion = (override: Partial<PirCriterionInput> = {}): PirCriterionInput => ({
  name: 'Criterion',
  weight: 1,
  entity_types_to_flag: ['Malware'],
  mode: FilterMode.And,
  rules: [entityRule()],
  ...override,
});

/**
 * Validate criteria and return the rejection message, if any.
 *
 * @param criteria The criteria to validate.
 * @param pirType The type of the PIR.
 * @returns The error message, or undefined when the criteria are valid.
 */
const validationMessage = async (
  criteria: PirCriterionInput[],
  pirType: PirType = PirType.ThreatCustom,
) => {
  try {
    await validatePirCriteria(testContext, ADMIN_USER, pirType, criteria);
    return undefined;
  } catch (e) {
    return (e as Error).message;
  }
};

/**
 * Validate a faulty second criterion, the first one being valid, to prove the 1-based numbering.
 *
 * @param override The faulty fields of the second criterion.
 * @param pirType The type of the PIR.
 * @returns The error message, or undefined when the criteria are valid.
 */
const secondCriterionMessage = (override: Partial<PirCriterionInput>, pirType: PirType = PirType.ThreatCustom) => {
  return validationMessage([buildCriterion(), buildCriterion(override)], pirType);
};

describe('validatePirCriteria', () => {
  describe('rejected criteria', () => {
    it('should reject a PIR without criterion', async () => {
      expect(await validationMessage([])).toEqual('A PIR must have at least one criterion');
    });

    it('should reject a blank name', async () => {
      expect(await secondCriterionMessage({ name: '   ' })).toEqual('Criterion 2 must have a name');
    });

    it('should reject a weight lower than 1', async () => {
      expect(await secondCriterionMessage({ weight: 0 })).toEqual('Criterion 2 must have a weight of at least 1');
    });

    it('should reject a weight that is not an integer', async () => {
      expect(await secondCriterionMessage({ weight: 1.5 })).toEqual('Criterion 2 must have a weight of at least 1');
    });

    it('should reject a criterion without rule', async () => {
      expect(await secondCriterionMessage({ rules: [] })).toEqual('Criterion 2 must have at least one rule');
    });

    it('should reject a criterion without entity type to flag', async () => {
      expect(await secondCriterionMessage({ entity_types_to_flag: [] })).toEqual('Criterion 2 must have at least one entity type to flag');
    });

    it('should reject entity types to flag that are not entity types', async () => {
      expect(await secondCriterionMessage({ entity_types_to_flag: ['Malware', 'uses', 'Not-A-Type'] }))
        .toEqual('Criterion 2 has entity types to flag that are not entity types: uses, Not-A-Type');
    });

    it('should reject a threat landscape PIR flagging other types than threats', async () => {
      expect(await secondCriterionMessage({ entity_types_to_flag: ['Malware', 'Report', 'Indicator'] }, PirType.ThreatLandscape))
        .toEqual('Criterion 2 of a threat landscape PIR can only flag campaigns, intrusion sets, threat actors and malware: Report, Indicator');
    });

    it('should reject a relationship rule without relationship_side', async () => {
      expect(await secondCriterionMessage({ rules: [relationshipRule(undefined, null as unknown as undefined)] }))
        .toEqual('Criterion 2 has a relationship rule without relationship_side');
    });

    it('should reject a relationship_side on an entity rule', async () => {
      const rule = { ...entityRule(), relationship_side: PirRelationshipSide.To };
      expect(await secondCriterionMessage({ rules: [rule] })).toEqual('Criterion 2 has a relationship_side on a entity rule');
    });

    it('should reject a relationship_side on a container rule', async () => {
      const rule = { kind: PirRuleKind.Container, relationship_side: PirRelationshipSide.To, filters: buildGroup([buildFilter('objectAssignee', ['id'])]) };
      expect(await secondCriterionMessage({ rules: [rule] })).toEqual('Criterion 2 has a relationship_side on a container rule');
    });

    it('should reject a rule with an empty filter group', async () => {
      expect(await secondCriterionMessage({ rules: [entityRule([])] })).toEqual('Criterion 2 has a rule without conditions');
    });

    it('should reject malformed filters', async () => {
      const rule = { kind: PirRuleKind.Entity, filters: { mode: FilterMode.And, filters: [{ key: ['objectLabel'] }] } as unknown as FilterGroup };
      expect(await secondCriterionMessage({ rules: [rule] })).toMatch(/^Criterion 2 has invalid filters: .+/);
    });

    it('should reject an unknown filter key', async () => {
      expect(await secondCriterionMessage({ rules: [entityRule([buildFilter('unknownKey', ['x'])])] }))
        .toEqual('Criterion 2 has invalid filters: Incorrect filter keys not existing in any schema definition');
    });

    it('should reject filter groups nested more than one level deep', async () => {
      const deepest = buildGroup([buildFilter('objectLabel', [LABEL_ID])]);
      const nested = buildGroup([buildFilter('objectLabel', [LABEL_ID])], [deepest]);
      const rule = { kind: PirRuleKind.Entity, filters: buildGroup([buildFilter('objectLabel', [LABEL_ID])], [nested]) };
      expect(await secondCriterionMessage({ rules: [rule] }))
        .toEqual('Criterion 2 has filter groups nested more than one level deep');
    });

    it('should reject a relationship rule without relationship type', async () => {
      const rule = relationshipRule([buildFilter('toId', ['id'])]);
      expect(await secondCriterionMessage({ rules: [rule] }))
        .toEqual('Criterion 2 has a relationship rule without a relationship type');
    });

    it('should reject a relationship type not allowed on the relationship side', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['authored-by'])], PirRelationshipSide.To);
      expect(await secondCriterionMessage({ rules: [rule] }))
        .toEqual('Criterion 2: the relationship type authored-by is not allowed with Malware on the to side');
    });

    it('should reject a relationship type allowed with none of the entity types to flag', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['targets', 'located-at'])]);
      expect(await secondCriterionMessage({
        entity_types_to_flag: ['Intrusion-Set', 'Malware'],
        rules: [rule],
      }))
        .toEqual('Criterion 2: the relationship type located-at is not allowed with Intrusion-Set or Malware on the from side');
    });

    it('should reject an entity type to flag allowed with none of the relationship types', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['targets', 'uses'])]);
      expect(await secondCriterionMessage({
        entity_types_to_flag: ['Malware', 'Sector'],
        rules: [rule],
      }))
        .toEqual('Criterion 2: the entity type to flag Sector is allowed with none of the relationship types targets, uses on the from side');
    });
  });

  describe('abstract entity types to flag on a relationship rule', () => {
    it('should accept the core object type on the from side of targets', async () => {
      const criterion = buildCriterion({
        entity_types_to_flag: ['Stix-Core-Object'],
        rules: [relationshipRule([buildFilter('entity_type', ['targets'])])],
      });
      expect(await validationMessage([criterion], PirType.ThreatCustom)).toBeUndefined();
    });

    it('should accept the domain object type on the from side of targets', async () => {
      const criterion = buildCriterion({
        entity_types_to_flag: ['Stix-Domain-Object'],
        rules: [relationshipRule([buildFilter('entity_type', ['targets'])])],
      });
      expect(await validationMessage([criterion], PirType.ThreatCustom)).toBeUndefined();
    });

    it('should reject the container type on the from side of targets', async () => {
      const criterion = buildCriterion({
        entity_types_to_flag: ['Container'],
        rules: [relationshipRule([buildFilter('entity_type', ['targets'])])],
      });
      expect(await validationMessage([criterion], PirType.ThreatCustom))
        .toEqual('Criterion 1: the relationship type targets is not allowed with Container on the from side');
    });
  });

  describe('accepted criteria', () => {
    it('should accept an entity rule with objectLabel', async () => {
      expect(await validationMessage([buildCriterion()])).toBeUndefined();
    });

    it('should accept a relationship rule on the to side with targets', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['targets'])], PirRelationshipSide.To);
      expect(await validationMessage([buildCriterion({ entity_types_to_flag: ['Sector'], rules: [rule] })])).toBeUndefined();
    });

    it('should accept an observable on the observable end of a relationship type', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['based-on'])], PirRelationshipSide.To);
      expect(await validationMessage([buildCriterion({ entity_types_to_flag: ['IPv4-Addr'], rules: [rule] })], PirType.ThreatCustom)).toBeUndefined();
    });

    it('should accept relationship types each allowed with some of the entity types to flag, not with all of them', async () => {
      // Threats that target, exploit or use a system: an intrusion set cannot exploit, the engine matches nothing for it.
      const rule = relationshipRule([buildFilter('entity_type', ['targets', 'exploits', 'uses'])]);
      expect(await validationMessage([buildCriterion({
        entity_types_to_flag: ['Intrusion-Set', 'Malware'],
        rules: [rule],
      })])).toBeUndefined();
    });

    it('should accept related-to and revoked-by whatever the entity type to flag', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['related-to', 'revoked-by'])]);
      expect(await validationMessage([buildCriterion({ entity_types_to_flag: ['Note'], rules: [rule] })], PirType.ThreatCustom)).toBeUndefined();
    });

    // located-at is not allowed with Malware on the from side: the rules below are accepted because they are not
    // restricted to it.
    it('should accept a relationship rule whose only relationship type is negated', async () => {
      const notLocatedAt = {
        ...buildFilter('entity_type', ['located-at']),
        operator: FilterOperator.NotEq,
      };
      const rule = relationshipRule([notLocatedAt, buildFilter('toId', ['id'])]);
      expect(await validationMessage([buildCriterion({ rules: [rule] })])).toBeUndefined();
    });

    it('should accept a relationship type in an OR next to a condition without type', async () => {
      const rule = {
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildGroup([buildFilter('entity_type', ['located-at']), buildFilter('toId', ['id'])], [], FilterMode.Or),
      };
      expect(await validationMessage([buildCriterion({ rules: [rule] })])).toBeUndefined();
    });

    it('should accept the abstract stix-core-relationship type whatever the entity type to flag', async () => {
      const rule = relationshipRule([buildFilter('entity_type', ['stix-core-relationship']), buildFilter('toId', ['id'])]);
      expect(await validationMessage([buildCriterion({ entity_types_to_flag: ['Note'], rules: [rule] })])).toBeUndefined();
    });

    it('should accept a container rule with objectAssignee', async () => {
      const rule = { kind: PirRuleKind.Container, filters: buildGroup([buildFilter('objectAssignee', ['id'])]) };
      expect(await validationMessage([buildCriterion({ rules: [rule] })])).toBeUndefined();
    });

    it('should accept the OR mode with two rules', async () => {
      const criterion = buildCriterion({
        mode: FilterMode.Or,
        rules: [entityRule(), relationshipRule()],
      });
      expect(await validationMessage([criterion])).toBeUndefined();
    });

    it('should accept one level of nested groups', async () => {
      const nested = buildGroup([buildFilter('objectLabel', [LABEL_ID])]);
      const rule = { kind: PirRuleKind.Entity, filters: buildGroup([buildFilter('objectLabel', [LABEL_ID])], [nested]) };
      expect(await validationMessage([buildCriterion({ rules: [rule] })])).toBeUndefined();
    });

    it('should accept the core object type for a custom PIR', async () => {
      const criterion = buildCriterion({ entity_types_to_flag: ['Stix-Core-Object'] });
      expect(await validationMessage([criterion], PirType.ThreatCustom)).toBeUndefined();
    });

    it('should accept a report for an origin PIR', async () => {
      const criterion = buildCriterion({ entity_types_to_flag: ['Report'] });
      expect(await validationMessage([criterion], PirType.ThreatOrigin)).toBeUndefined();
    });

    it('should accept threat actors for a threat landscape PIR', async () => {
      const criterion = buildCriterion({
        entity_types_to_flag: [
          'Threat-Actor',
          'Threat-Actor-Group',
          'Threat-Actor-Individual',
          'Campaign',
          'Intrusion-Set',
          'Malware',
        ],
      });
      expect(await validationMessage([criterion], PirType.ThreatLandscape)).toBeUndefined();
    });
  });

  describe('conditions on the related entity and conditions more than one step away', () => {
    const REGARDING_OF_MESSAGE = 'Criterion 2 uses regardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.';
    const DYNAMIC_REGARDING_OF_MESSAGE = 'Criterion 2 uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.';

    /**
     * Build a filter whose values are composite (regardingOf, dynamicRegardingOf) or nested groups (dynamicFrom, dynamicTo).
     *
     * @param key The filter key.
     * @param values The composite values or the nested groups.
     * @returns A filter.
     */
    const buildCompositeFilter = (key: string, values: unknown[]): Filter => ({
      key: [key],
      values: values as string[],
      operator: FilterOperator.Eq,
      mode: FilterMode.Or,
    });

    /**
     * Build the values of a regardingOf filter.
     *
     * @param ids The ids of the related entities.
     * @param dynamic The filter group of the related entity, none when absent.
     * @returns The regardingOf values.
     */
    const regardingOfValues = (ids: string[], dynamic?: FilterGroup) => [
      { key: 'relationship_type', values: ['targets'] },
      ...(ids.length > 0 ? [{ key: 'id', values: ids }] : []),
      ...(dynamic ? [{ key: 'dynamic', values: [dynamic] }] : []),
    ];

    /**
     * Build the values of a dynamicRegardingOf filter.
     *
     * @param dynamic The filter group of the related entity, none when absent.
     * @returns The dynamicRegardingOf values.
     */
    const dynamicRegardingOfValues = (dynamic?: FilterGroup) => [
      { key: 'relationship_type', values: ['targets'] },
      ...(dynamic ? [{ key: 'dynamic', values: [dynamic] }] : []),
    ];

    /**
     * Build a group reading a Threat-Actor-Group with one more filter.
     *
     * @param inner The more filter.
     * @returns A filter group.
     */
    const actorWith = (inner: Filter): FilterGroup => buildGroup([buildFilter('entity_type', ['Threat-Actor-Group']), inner]);

    /**
     * Build a criterion flagging vulnerabilities with a targets rule on the to side, reading its actors with dynamicFrom.
     *
     * @param actor The group read by dynamicFrom.
     * @returns A criterion.
     */
    const targetsCriterion = (actor: FilterGroup): PirCriterionInput => buildCriterion({
      entity_types_to_flag: ['Vulnerability'],
      rules: [relationshipRule(
        [buildFilter('entity_type', ['targets']), buildCompositeFilter('dynamicFrom', [actor])],
        PirRelationshipSide.To,
      )],
    });

    /**
     * Build a criterion flagging vulnerabilities with an entity rule.
     *
     * @param filters The filters of the rule.
     * @returns A criterion.
     */
    const entityCriterion = (filters: Filter[]): PirCriterionInput => buildCriterion({
      entity_types_to_flag: ['Vulnerability'],
      rules: [entityRule(filters)],
    });

    const labelGroup = buildGroup([buildFilter('objectLabel', [LABEL_ID])]);

    it('should reject a dynamicTo inside a dynamicFrom, numbering the criterion', async () => {
      const deeper = actorWith(buildCompositeFilter('dynamicTo', [buildGroup([buildFilter('entity_type', ['Country'])])]));

      expect(await validationMessage([buildCriterion(), targetsCriterion(deeper)])).toEqual(
        'Criterion 2 uses a condition more than one step away from the related entity (dynamicTo inside dynamicFrom): the PIR cannot keep it up to date. Use a condition on the related entity or on its own relationships.',
      );
    });

    it('should reject a regardingOf with a condition on the related entity', async () => {
      const criterion = entityCriterion([buildCompositeFilter('regardingOf', regardingOfValues([], labelGroup))]);

      expect(await validationMessage([buildCriterion(), criterion])).toEqual(REGARDING_OF_MESSAGE);
    });

    it('should reject a regardingOf with a condition inside a dynamicFrom, before the deeper check', async () => {
      const actor = actorWith(buildCompositeFilter('regardingOf', regardingOfValues([], labelGroup)));

      expect(await validationMessage([buildCriterion(), targetsCriterion(actor)])).toEqual(REGARDING_OF_MESSAGE);
    });

    it('should reject a dynamicRegardingOf with a condition on the related entity', async () => {
      const criterion = entityCriterion([buildCompositeFilter('dynamicRegardingOf', dynamicRegardingOfValues(labelGroup))]);

      expect(await validationMessage([buildCriterion(), criterion])).toEqual(DYNAMIC_REGARDING_OF_MESSAGE);
    });

    it('should reject a dynamicRegardingOf with a condition inside a dynamicFrom', async () => {
      const actor = actorWith(buildCompositeFilter('dynamicRegardingOf', dynamicRegardingOfValues(labelGroup)));

      expect(await validationMessage([buildCriterion(), targetsCriterion(actor)])).toEqual(DYNAMIC_REGARDING_OF_MESSAGE);
    });

    it('should accept a dynamicRegardingOf with an empty or missing dynamic group', async () => {
      const empty = buildGroup([]);

      expect(await validationMessage([entityCriterion([buildCompositeFilter('dynamicRegardingOf', dynamicRegardingOfValues(empty))])])).toBeUndefined();
      expect(await validationMessage([entityCriterion([buildCompositeFilter('dynamicRegardingOf', dynamicRegardingOfValues())])])).toBeUndefined();
    });

    it('should accept a dynamicFrom reading a regardingOf on a related entity id', async () => {
      const actor = actorWith(buildCompositeFilter('regardingOf', regardingOfValues([LABEL_ID])));

      expect(await validationMessage([targetsCriterion(actor)])).toBeUndefined();
    });
  });
});
