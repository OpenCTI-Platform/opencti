import { describe, expect, it } from 'vitest';
import {
  FilterMode,
  FilterOperator,
  type PirCriterionInput,
  PirRuleKind,
  type PirRuleInput,
  PirScoringConditionKind,
  PirScoringDirection,
  type PirScoringRuleInput,
  PirSubjectSide,
} from '../../../../src/generated/graphql';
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

  describe('conditions more than one step away', () => {
    // A Threat-Actor-Group that targets a country, or the regions it targets.
    const actorWith = (innerFilter: { key: string; values: unknown[] }) => ({
      mode: FilterMode.And,
      filterGroups: [],
      filters: [
        { key: ['entity_type'], values: ['Threat-Actor-Group'], operator: FilterOperator.Eq, mode: FilterMode.Or },
        { key: [innerFilter.key], values: innerFilter.values as string[], operator: FilterOperator.Eq, mode: FilterMode.Or },
      ],
    });

    // A relationship rule `targets` on the `to` side, reading the actors with dynamicFrom.
    const targetsRuleWith = (actor: unknown): PirRuleInput => ({
      kind: PirRuleKind.Relationship,
      subject_side: PirSubjectSide.To,
      filters: {
        mode: FilterMode.And,
        filterGroups: [],
        filters: [
          { key: ['entity_type'], values: ['targets'], operator: FilterOperator.Eq, mode: FilterMode.Or },
          { key: ['dynamicFrom'], values: [actor] as unknown as string[], operator: FilterOperator.Eq, mode: FilterMode.Or },
        ],
      },
    });

    it('rejects a dynamicTo inside dynamicFrom, with the criterion position', async () => {
      const deeper = targetsRuleWith(actorWith({
        key: 'dynamicTo',
        values: [buildFilterGroup('entity_type', ['Country'])],
      }));
      const criteria = [
        buildCriterion(),
        buildCriterion({ subject_types: ['Vulnerability'], rules: [deeper] }),
      ];

      await expect(validate(criteria)).rejects.toThrow(
        'Criterion 2 uses a condition more than one step away from the related entity (dynamicTo inside dynamicFrom): the PIR cannot keep it up to date. Use a condition on the related entity or on its own relationships.',
      );
    });

    const REGARDING_OF_MESSAGE = 'Criterion 1 uses regardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.';
    const regardingOfWithCondition = [
      { key: 'relationship_type', values: ['targets'] },
      { key: 'dynamic', values: [buildFilterGroup('objectLabel', ['label-internal-id'])] },
    ];

    it('rejects a top-level regardingOf carrying a dynamic sub-value', async () => {
      const rule: PirRuleInput = {
        kind: PirRuleKind.Entity,
        filters: buildFilterGroup('regardingOf', regardingOfWithCondition),
      };

      await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })]))
        .rejects.toThrow(REGARDING_OF_MESSAGE);
    });

    it('rejects a regardingOf carrying a dynamic sub-value inside dynamicFrom, before the deeper check', async () => {
      const rule = targetsRuleWith(actorWith({
        key: 'regardingOf',
        values: regardingOfWithCondition,
      }));

      await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })]))
        .rejects.toThrow(REGARDING_OF_MESSAGE);
    });

    it('rejects a rule holding both a regardingOf and a dynamicRegardingOf with a condition with the regardingOf message', async () => {
      const rule: PirRuleInput = {
        kind: PirRuleKind.Entity,
        filters: {
          mode: FilterMode.And,
          filterGroups: [],
          filters: [
            { key: ['regardingOf'], values: regardingOfWithCondition as unknown as string[], operator: FilterOperator.Eq, mode: FilterMode.Or },
            {
              key: ['dynamicRegardingOf'],
              values: [
                { key: 'relationship_type', values: ['targets'] },
                { key: 'dynamic', values: [buildFilterGroup('entity_type', ['Threat-Actor-Group'])] },
              ] as unknown as string[],
              operator: FilterOperator.Eq,
              mode: FilterMode.Or,
            },
          ],
        },
      };

      await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })]))
        .rejects.toThrow(REGARDING_OF_MESSAGE);
    });

    it('accepts a relationship rule whose dynamicFrom holds a dynamicRegardingOf with an empty dynamic group', async () => {
      const rule = targetsRuleWith(actorWith({
        key: 'dynamicRegardingOf',
        values: [
          { key: 'relationship_type', values: ['targets'] },
          {
            key: 'dynamic',
            values: [{
              mode: FilterMode.And,
              filters: [],
              filterGroups: [],
            }],
          },
        ],
      }));

      await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })])).resolves.toBeUndefined();
    });

    it('accepts E10: a relationship rule whose dynamicFrom holds a regardingOf on a country', async () => {
      const rule = targetsRuleWith(actorWith({
        key: 'regardingOf',
        values: [
          { key: 'relationship_type', values: ['targets'] },
          { key: 'id', values: ['france-internal-id'] },
        ],
      }));

      await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })])).resolves.toBeUndefined();
    });

    describe('dynamicRegardingOf with a condition on the related entity', () => {
      const DYNAMIC_REGARDING_OF_MESSAGE = 'Criterion 1 uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.';

      /**
       * Build the values of a dynamicRegardingOf filter.
       *
       * @param relationshipType The relationship type.
       * @param dynamic The filter groups of the related entity, no dynamic sub-filter when absent.
       * @returns The dynamicRegardingOf values.
       */
      const dynamicRegardingOf = (relationshipType: string, dynamic?: unknown[]) => [
        { key: 'relationship_type', values: [relationshipType] },
        ...(dynamic
          ? [{ key: 'dynamic', values: dynamic }]
          : []),
      ];

      // An actor that targets France: a condition on the related entity.
      const actorTargetsFrance = actorWith({
        key: 'regardingOf',
        values: [
          { key: 'relationship_type', values: ['targets'] },
          { key: 'id', values: ['france-internal-id'] },
        ],
      });

      /**
       * Build an entity rule on vulnerabilities.
       *
       * @param filters The filter group of the rule.
       * @returns The criterion holding the rule.
       */
      const vulnerabilityCriterion = (filters: unknown): PirCriterionInput => buildCriterion({
        subject_types: ['Vulnerability'],
        rules: [{
          kind: PirRuleKind.Entity,
          filters: filters as PirRuleInput['filters'],
        }],
      });

      it('rejects the entity-rule form of E10, with the criterion position', async () => {
        const criteria = [
          buildCriterion(),
          vulnerabilityCriterion(buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf('targets', [actorTargetsFrance]))),
        ];

        await expect(validate(criteria)).rejects.toThrow(
          'Criterion 2 uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.',
        );
      });

      it('rejects it inside a dynamicFrom group', async () => {
        const rule = targetsRuleWith(actorWith({
          key: 'dynamicRegardingOf',
          values: dynamicRegardingOf('targets', [buildFilterGroup('entity_type', ['Region'])]),
        }));

        await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })]))
          .rejects.toThrow(DYNAMIC_REGARDING_OF_MESSAGE);
      });

      it('rejects it in the subject-side group of a relationship rule', async () => {
        const vulnerability = {
          mode: FilterMode.And,
          filterGroups: [],
          filters: [
            { key: ['entity_type'], values: ['Vulnerability'], operator: FilterOperator.Eq, mode: FilterMode.Or },
            {
              key: ['dynamicRegardingOf'],
              values: dynamicRegardingOf('has', [buildFilterGroup('entity_type', ['Software'])]),
              operator: FilterOperator.Eq,
              mode: FilterMode.Or,
            },
          ],
        };
        const rule: PirRuleInput = {
          kind: PirRuleKind.Relationship,
          subject_side: PirSubjectSide.To,
          filters: {
            mode: FilterMode.And,
            filterGroups: [],
            filters: [
              { key: ['entity_type'], values: ['targets'], operator: FilterOperator.Eq, mode: FilterMode.Or },
              { key: ['dynamicTo'], values: [vulnerability] as unknown as string[], operator: FilterOperator.Eq, mode: FilterMode.Or },
            ],
          },
        };

        await expect(validate([buildCriterion({ subject_types: ['Vulnerability'], rules: [rule] })]))
          .rejects.toThrow(DYNAMIC_REGARDING_OF_MESSAGE);
      });

      it('rejects it inside an OR group', async () => {
        const filters = {
          mode: FilterMode.And,
          filters: [],
          filterGroups: [{
            mode: FilterMode.Or,
            filterGroups: [],
            filters: [
              { key: ['objectLabel'], values: ['label-internal-id'], operator: FilterOperator.Eq, mode: FilterMode.Or },
              {
                key: ['dynamicRegardingOf'],
                values: dynamicRegardingOf('targets', [actorTargetsFrance]),
                operator: FilterOperator.Eq,
                mode: FilterMode.Or,
              },
            ],
          }],
        };

        await expect(validate([vulnerabilityCriterion(filters)])).rejects.toThrow(DYNAMIC_REGARDING_OF_MESSAGE);
      });

      it('accepts a dynamicRegardingOf with an empty dynamic group', async () => {
        const filters = buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf('targets', [{
          mode: FilterMode.And,
          filters: [],
          filterGroups: [],
        }]));

        await expect(validate([vulnerabilityCriterion(filters)])).resolves.toBeUndefined();
      });

      it('accepts a dynamicRegardingOf without dynamic group', async () => {
        await expect(validate([vulnerabilityCriterion(buildFilterGroup('dynamicRegardingOf', dynamicRegardingOf('targets')))]))
          .resolves.toBeUndefined();
      });

      it('accepts a regardingOf with relationship types and ids', async () => {
        const filters = buildFilterGroup('regardingOf', [
          { key: 'relationship_type', values: ['targets'] },
          { key: 'id', values: ['france-internal-id'] },
        ]);

        await expect(validate([vulnerabilityCriterion(filters)])).resolves.toBeUndefined();
      });
    });
  });

  describe('scoring rules', () => {
    const propertyRule = (overrides: Record<string, unknown> = {}) => ({
      points: 5,
      condition: { kind: PirScoringConditionKind.Property, filters: buildFilterGroup('malware_types', ['ransomware']) },
      ...overrides,
    }) as PirScoringRuleInput;
    const linkRule = (condition: Record<string, unknown> = {}) => ({
      points: 3,
      condition: { kind: PirScoringConditionKind.Link, relationship_type: 'targets', direction: PirScoringDirection.From, target_ids: ['target-1'], ...condition },
    }) as PirScoringRuleInput;
    const pathRule = (condition: Record<string, unknown> = {}) => ({
      points: 2,
      condition: {
        kind: PirScoringConditionKind.Path,
        relationship_type: 'uses',
        direction: PirScoringDirection.From,
        intermediate_type: 'Intrusion-Set',
        second_relationship_type: 'targets',
        target_ids: ['target-1'],
        ...condition,
      },
    }) as PirScoringRuleInput;
    const withScoringRules = (scoringRules: PirScoringRuleInput[]) => [
      buildCriterion(),
      buildCriterion({ scoring_rules: scoringRules }),
    ];

    it('accepts property, link and path scoring rules', async () => {
      await expect(validate(withScoringRules([propertyRule({ applies_to_type: 'Malware' }), linkRule(), pathRule()]))).resolves.toBeUndefined();
    });

    it('accepts negative points', async () => {
      await expect(validate(withScoringRules([propertyRule({ points: -4 })]))).resolves.toBeUndefined();
    });

    it('rejects a property scoring rule without filters', async () => {
      await expect(validate(withScoringRules([linkRule(), propertyRule({ condition: { kind: PirScoringConditionKind.Property } })])))
        .rejects.toThrow('Scoring rule 2 of criterion 2 needs filters');
    });

    it('rejects a property scoring rule with an empty filter group', async () => {
      const condition = { kind: PirScoringConditionKind.Property, filters: { mode: FilterMode.And, filters: [], filterGroups: [] } };
      await expect(validate(withScoringRules([propertyRule({ condition })]))).rejects.toThrow('Scoring rule 1 of criterion 2 needs filters');
    });

    it('rejects a link scoring rule without relationship_type', async () => {
      await expect(validate(withScoringRules([linkRule({ relationship_type: undefined })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 needs a relationship type');
    });

    it('rejects a link scoring rule with empty target_ids', async () => {
      await expect(validate(withScoringRules([linkRule({ target_ids: [] })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 needs at least one target');
    });

    it('rejects a path scoring rule without relationship_type or with empty target_ids', async () => {
      await expect(validate(withScoringRules([pathRule({ relationship_type: '' })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 needs a relationship type');
      await expect(validate(withScoringRules([pathRule({ target_ids: undefined })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 needs at least one target');
    });

    it('rejects a path scoring rule without intermediate_type', async () => {
      await expect(validate(withScoringRules([pathRule({ intermediate_type: undefined })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 needs an intermediate type');
    });

    it('rejects a path scoring rule without second_relationship_type', async () => {
      await expect(validate(withScoringRules([pathRule({ second_relationship_type: undefined })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 needs a second relationship type');
    });

    it('rejects an applies_to_type outside the subject types of the criterion', async () => {
      await expect(validate(withScoringRules([propertyRule({ applies_to_type: 'Intrusion-Set' })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 applies to Intrusion-Set, which is not a subject type of the criterion');
    });

    it('rejects 0 points', async () => {
      await expect(validate(withScoringRules([propertyRule({ points: 0 })])))
        .rejects.toThrow('Scoring rule 1 of criterion 2 must add or remove points');
    });
  });
});
