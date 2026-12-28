import { describe, expect, it } from 'vitest';
import { PirCreationFormData, pirFormDataToMutationInput } from './pir-form-utils';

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

    it('should turn each rule of a custom PIR criterion into an entity rule', () => {
      const toFilters = (value: string) => ({
        mode: 'and',
        filters: [{ id: value, key: 'malware_types', values: [value], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      });
      const toRule = (value: string) => ({
        kind: 'entity',
        filters: {
          mode: 'and',
          filters: [{ key: ['malware_types'], values: [value], operator: 'eq', mode: 'or' }],
          filterGroups: [],
        },
      });
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        entity_types_to_flag: ['Malware'],
        criteria: [{
          id: 'criterion-1',
          name: 'Ransomware',
          mode: 'or',
          rules: [
            { id: 'rule-1', kind: 'entity', relationship_side: 'from', filters: toFilters('ransomware') },
            { id: 'rule-2', kind: 'entity', relationship_side: 'from', filters: toFilters('wiper') },
          ],
        }],
      });

      expect(input.pir_criteria).toEqual([{
        name: 'Ransomware',
        weight: 1,
        mode: 'or',
        entity_types_to_flag: ['Malware'],
        rules: [toRule('ransomware'), toRule('wiper')],
      }]);
    });

    it('should send the kind of each rule, and the side of the relationship ones only', () => {
      const filters = { mode: 'and', filters: [], filterGroups: [] };
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        criteria: [{
          id: 'criterion-1',
          name: 'Ransomware',
          mode: 'and',
          rules: [
            { id: 'rule-1', kind: 'relationship', relationship_side: 'to', filters },
            { id: 'rule-2', kind: 'container', relationship_side: 'to', filters },
          ],
        }],
      });

      expect(input.pir_criteria[0].rules).toEqual([
        { kind: 'relationship', relationship_side: 'to', filters },
        { kind: 'container', filters },
      ]);
    });

    it('should send the relationship type of a relationship rule as the entity type the API reads', () => {
      const relationshipType = { key: 'relationship_type', values: ['uses'], operator: 'eq', mode: 'or' };
      const apiType = { key: ['entity_type'], values: ['uses'], operator: 'eq', mode: 'or' };
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        criteria: [{
          id: 'criterion-1',
          name: 'Ransomware',
          mode: 'and',
          rules: [{
            id: 'rule-1',
            kind: 'relationship',
            relationship_side: 'from',
            filters: {
              mode: 'and',
              filters: [relationshipType],
              filterGroups: [{ mode: 'or', filters: [relationshipType], filterGroups: [] }],
            },
          }],
        }],
      });

      expect(input.pir_criteria[0].rules[0].filters).toEqual({
        mode: 'and',
        filters: [apiType],
        filterGroups: [{ mode: 'or', filters: [apiType], filterGroups: [] }],
      });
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
