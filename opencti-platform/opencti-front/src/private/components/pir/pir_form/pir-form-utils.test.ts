import { describe, expect, it } from 'vitest';
import { PirCreationFormData, pirFormDataToMutationInput } from './pir-form-utils';

describe('PIR form utils', () => {
  describe('pirFormDataToMutationInput()', () => {
    const baseData: PirCreationFormData = {
      name: 'Super PIR',
      description: 'Super description',
      pir_rescan_days: 30,
      confidence: 50,
      criteria: [
        {
          weight: 2,
          subject_types: ['Malware'],
          mode: 'or',
          rules: [
            {
              kind: 'entity',
              filters: {
                id: 'group-1',
                mode: 'and',
                filters: [
                  { id: 'filter-1', key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' },
                ],
                filterGroups: [],
              },
            },
            {
              kind: 'relationship',
              subject_side: 'from',
              filters: {
                id: 'group-2',
                mode: 'and',
                filters: [
                  { id: 'filter-2', key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' },
                ],
                filterGroups: [],
              },
            },
          ],
        },
      ],
    };

    it('pirFormDataToMutationInput maps criteria, rules and confidence without pir_type', () => {
      const input = pirFormDataToMutationInput(baseData);

      expect(input).not.toHaveProperty('pir_type');
      expect(input).toEqual({
        name: 'Super PIR',
        description: 'Super description',
        pir_rescan_days: 30,
        pir_criteria: [
          {
            weight: 2,
            subject_types: ['Malware'],
            mode: 'or',
            rules: [
              {
                kind: 'entity',
                filters: {
                  mode: 'and',
                  filters: [
                    { key: ['malware_types'], values: ['ransomware'], operator: 'eq', mode: 'or' },
                  ],
                  filterGroups: [],
                },
              },
              {
                kind: 'relationship',
                subject_side: 'from',
                filters: {
                  mode: 'and',
                  filters: [
                    { key: ['entity_type'], values: ['uses'], operator: 'eq', mode: 'or' },
                  ],
                  filterGroups: [],
                },
              },
            ],
          },
        ],
        pir_filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{
            key: ['confidence'],
            values: ['50'],
            operator: 'gte',
            mode: 'or',
          }],
        },
      });
    });

    it('should not set description if empty', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        description: '',
      });
      expect(input.description).toEqual(undefined);
    });

    it('should not send a subject side on non relationship rules', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        criteria: [{
          ...baseData.criteria[0],
          rules: [{
            ...baseData.criteria[0].rules[0],
            subject_side: 'to',
          }],
        }],
      });
      expect(input.pir_criteria[0].rules[0]).not.toHaveProperty('subject_side');
    });
  });
});
