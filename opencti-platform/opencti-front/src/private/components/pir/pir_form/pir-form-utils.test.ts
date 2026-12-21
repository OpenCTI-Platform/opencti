import { describe, expect, it } from 'vitest';
import { PirCreationFormData, pirFormDataToMutationInput } from './pir-form-utils';
import type { PirAddInput } from './__generated__/PirCreationMutation.graphql';

describe('PIR form utils', () => {
  describe('pirFormDataToMutationInput()', () => {
    const baseData: PirCreationFormData = {
      name: 'Super PIR',
      pir_type: 'THREAT_LANDSCAPE',
      description: 'Super description',
      pir_rescan_days: 30,
      confidence: 80,
      locations: [{ label: 'FR', value: 'fr' }, { label: 'EN', value: 'en' }],
      sectors: [{ label: 'Energy', value: 'energy' }],
      entity_types_to_flag: [],
      criteria: [],
    };

    it('should transform data correctly', () => {
      expect(pirFormDataToMutationInput(baseData)).toEqual({
        name: 'Super PIR',
        pir_type: 'THREAT_LANDSCAPE',
        description: 'Super description',
        pir_rescan_days: 30,
        pir_criteria: [
          {
            name: 'targets FR',
            weight: 1,
            entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
            mode: 'and',
            rules: [{
              kind: 'relationship',
              relationship_side: 'from',
              filters: {
                mode: 'and',
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
                  { key: ['toId'], values: ['fr'], operator: 'eq', mode: 'or' },
                ],
              },
            }],
          },
          {
            name: 'targets EN',
            weight: 1,
            entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
            mode: 'and',
            rules: [{
              kind: 'relationship',
              relationship_side: 'from',
              filters: {
                mode: 'and',
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
                  { key: ['toId'], values: ['en'], operator: 'eq', mode: 'or' },
                ],
              },
            }],
          },
          {
            name: 'targets Energy',
            weight: 1,
            entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
            mode: 'and',
            rules: [{
              kind: 'relationship',
              relationship_side: 'from',
              filters: {
                mode: 'and',
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
                  { key: ['toId'], values: ['energy'], operator: 'eq', mode: 'or' },
                ],
              },
            }],
          },
        ],
        pir_filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{
            key: ['confidence'],
            values: ['80'],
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

    it('should have 0 for confidence if null', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        confidence: null,
      });
      expect(input.pir_filters).toEqual({
        mode: 'and',
        filterGroups: [],
        filters: [{
          key: ['confidence'],
          values: ['0'],
          operator: 'gte',
          mode: 'or',
        }],
      });
    });

    it('should give the flagged types of the form to each criterion of a custom PIR', () => {
      const rules: PirAddInput['pir_criteria'][number]['rules'] = [{
        kind: 'entity',
        filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{ key: ['entity_type'], values: ['Malware'], operator: 'eq', mode: 'or' }],
        },
      }];
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        entity_types_to_flag: ['Malware', 'Report'],
        criteria: [
          { name: 'Ransomware', weight: 1, mode: 'and', rules },
          { name: 'Phishing', weight: 2, mode: 'or', rules },
        ],
      });
      expect(input.pir_type).toEqual('THREAT_CUSTOM');
      expect(input.pir_criteria).toEqual([
        { name: 'Ransomware', weight: 1, mode: 'and', rules, entity_types_to_flag: ['Malware', 'Report'] },
        { name: 'Phishing', weight: 2, mode: 'or', rules, entity_types_to_flag: ['Malware', 'Report'] },
      ]);
    });

    it('should keep the threat landscape types to flag whatever the flagged types of the form', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        entity_types_to_flag: ['Report'],
      });
      expect(input.pir_criteria.map((criterion) => criterion.entity_types_to_flag)).toEqual([
        ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
        ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
        ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
      ]);
    });
  });
});
