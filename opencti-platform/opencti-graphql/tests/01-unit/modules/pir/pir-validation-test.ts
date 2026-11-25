import { describe, expect, it } from 'vitest';
import { FilterMode, FilterOperator, type PirCriterionInput, PirRuleKind, type PirRuleInput, PirSubjectSide } from '../../../../src/generated/graphql';
import { validatePirCriteria } from '../../../../src/modules/pir/pir-validation';
import { testContext } from '../../../utils/testQuery';

/**
 * Build a filter group made of one filter.
 *
 * @param key The filter key.
 * @param values The filter values.
 * @returns A filter group.
 */
const buildFilterGroup = (key: string, values: unknown[]) => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: [{ key: [key], values: values as string[], operator: FilterOperator.Eq, mode: FilterMode.Or }],
});

/**
 * Build a relationship rule on a relationship type.
 *
 * @param relationshipType The relationship type named by the rule.
 * @param subjectSide The side of the subject.
 * @returns A relationship rule input.
 */
const buildRelationshipRule = (relationshipType: string, subjectSide: PirSubjectSide = PirSubjectSide.From): PirRuleInput => ({
  kind: PirRuleKind.Relationship,
  subject_side: subjectSide,
  filters: buildFilterGroup('entity_type', [relationshipType]),
});

/**
 * Build a valid criterion that can be altered by the tests.
 *
 * @param overrides The fields to override.
 * @returns A criterion input.
 */
const buildCriterion = (overrides: Partial<PirCriterionInput> = {}): PirCriterionInput => ({
  weight: 1,
  subject_types: ['Malware'],
  mode: FilterMode.And,
  rules: [buildRelationshipRule('uses')],
  ...overrides,
});

const validate = (criteria: PirCriterionInput[]) => validatePirCriteria(testContext, {} as any, criteria);

describe('Pir validation: validatePirCriteria()', () => {
  it('rejects no criteria', async () => {
    await expect(validate([])).rejects.toThrow('A PIR must have at least one criterion');
  });

  it('rejects a criterion without rules', async () => {
    await expect(validate([buildCriterion({ rules: [] })])).rejects.toThrow('A criterion must have at least one rule');
  });

  it('rejects empty subject_types', async () => {
    await expect(validate([buildCriterion({ subject_types: [] })])).rejects.toThrow('A criterion must have at least one subject type');
  });

  it('rejects a non-entity type in subject_types', async () => {
    await expect(validate([buildCriterion({ subject_types: ['Malware', 'targets'] })]))
      .rejects.toThrow('Criterion subject types must be entity types');
  });

  it('rejects subject_side on an entity rule', async () => {
    const rule: PirRuleInput = { kind: PirRuleKind.Entity, subject_side: PirSubjectSide.From, filters: buildFilterGroup('malware_types', ['trojan']) };
    await expect(validate([buildCriterion({ rules: [rule] })])).rejects.toThrow('Only a relationship rule can have a subject_side');
  });

  it('rejects a relationship rule without subject_side', async () => {
    const rule: PirRuleInput = { kind: PirRuleKind.Relationship, filters: buildFilterGroup('entity_type', ['uses']) };
    await expect(validate([buildCriterion({ rules: [rule] })])).rejects.toThrow('A relationship rule must have a subject_side');
  });

  it('rejects an empty FilterGroup', async () => {
    const rule: PirRuleInput = { kind: PirRuleKind.Entity, filters: { mode: FilterMode.And, filters: [], filterGroups: [] } };
    await expect(validate([buildCriterion({ rules: [rule] })])).rejects.toThrow('A rule must not have an empty filter group');
  });

  it('rejects a relationship rule naming no relationship type', async () => {
    const rule: PirRuleInput = { kind: PirRuleKind.Relationship, subject_side: PirSubjectSide.From, filters: buildFilterGroup('toId', ['some-id']) };
    await expect(validate([buildCriterion({ rules: [rule] })]))
      .rejects.toThrow('A relationship rule must name at least one relationship type');
  });

  it('rejects Malware as target of targets', async () => {
    const criterion = buildCriterion({ subject_types: ['Malware'], rules: [buildRelationshipRule('targets', PirSubjectSide.To)] });
    await expect(validate([criterion])).rejects.toThrow('The relationship type targets is not allowed with Malware on the to side');
  });

  it('accepts a negated type that the subject side does not allow', async () => {
    const criterion = buildCriterion({
      subject_types: ['Malware'],
      rules: [{
        kind: PirRuleKind.Relationship,
        subject_side: PirSubjectSide.To,
        filters: {
          mode: FilterMode.And,
          filterGroups: [],
          filters: [{ key: ['entity_type'], values: ['targets'], operator: FilterOperator.NotEq, mode: FilterMode.Or }],
        },
      }],
    });
    await expect(validate([criterion])).resolves.toBeUndefined();
  });

  it('checks the side of the types of every OR branch', async () => {
    const criterion = buildCriterion({
      subject_types: ['Malware'],
      rules: [{
        kind: PirRuleKind.Relationship,
        subject_side: PirSubjectSide.To,
        filters: {
          mode: FilterMode.Or,
          filters: [],
          filterGroups: [buildFilterGroup('entity_type', ['uses']), buildFilterGroup('entity_type', ['targets'])],
        },
      }],
    });
    await expect(validate([criterion])).rejects.toThrow('The relationship type targets is not allowed with Malware on the to side');
  });

  it('accepts Malware as source of targets', async () => {
    const criterion = buildCriterion({ subject_types: ['Malware'], rules: [buildRelationshipRule('targets', PirSubjectSide.From)] });
    await expect(validate([criterion])).resolves.toBeUndefined();
  });

  it('accepts a sighting rule with any subject type', async () => {
    const criterion = buildCriterion({
      subject_types: ['Indicator'],
      rules: [buildRelationshipRule('stix-sighting-relationship', PirSubjectSide.From)],
    });
    await expect(validate([criterion])).resolves.toBeUndefined();
  });

  it('accepts E9', async () => {
    const criterion = buildCriterion({
      subject_types: ['Malware'],
      mode: FilterMode.Or,
      rules: [
        { kind: PirRuleKind.Entity, filters: buildFilterGroup('malware_types', ['trojan']) },
        {
          kind: PirRuleKind.Relationship,
          subject_side: PirSubjectSide.From,
          filters: {
            mode: FilterMode.And,
            filterGroups: [],
            filters: [
              { key: ['entity_type'], values: ['uses'], operator: FilterOperator.Eq, mode: FilterMode.Or },
              {
                key: ['dynamicTo'],
                values: [buildFilterGroup('entity_type', ['Attack-Pattern'])] as unknown as string[],
                operator: FilterOperator.Eq,
                mode: FilterMode.Or,
              },
            ],
          },
        },
      ],
    });
    await expect(validate([criterion])).resolves.toBeUndefined();
  });
});
