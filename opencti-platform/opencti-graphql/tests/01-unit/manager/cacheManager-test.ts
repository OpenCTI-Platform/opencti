import { describe, expect, it, vi } from 'vitest';
import { extractResolvedFiltersFromInstance } from '../../../src/manager/cacheManager';
import { logApp } from '../../../src/config/conf';
import type { BasicStoreCommon } from '../../../src/types/store';

const instanceOfPlaybookListenKnowledgeWithSelectedEntities = {
  playbook_definition: '{"nodes":[{"id":"id1","name":"Listen knowledge events","position":{"x":0,"y":0},"component_id":"PLAYBOOK_INTERNAL_DATA_STREAM","configuration":"{\\"create\\":true,\\"update\\":true,\\"delete\\":false,\\"filters\\":\\"{\\\\\\"mode\\\\\\":\\\\\\"and\\\\\\",\\\\\\"filters\\\\\\":[{\\\\\\"key\\\\\\":[\\\\\\"fromId\\\\\\"],\\\\\\"operator\\\\\\":\\\\\\"eq\\\\\\",\\\\\\"values\\\\\\":[\\\\\\"id2\\\\\\",\\\\\\"id3\\\\\\",\\\\\\"id4\\\\\\",\\\\\\"id5\\\\\\"],\\\\\\"mode\\\\\\":\\\\\\"or\\\\\\"}],\\\\\\"filterGroups\\\\\\":[]}\\"}"},{"id":"id6","name":"Send to notifier","position":{"x":0,"y":150},"component_id":"PLAYBOOK_NOTIFIER_COMPONENT","configuration":"{\\"notifiers\\":[\\"id7\\"],\\"authorized_members\\":[{\\"label\\":\\"admin@opencti.io\\",\\"value\\":\\"id8\\",\\"type\\":\\"User\\"}]}"}],"links":[{"id":"id9","from":{"id":"id1","port":"out"},"to":{"id":"id6"}}]}',
  entity_type: 'Playbook',
} as unknown as BasicStoreCommon;

const instanceOfPlaybookListenKnowledgeWithNoSelectedEntities = {
  playbook_definition: '{"nodes":[{"id":"02f24be8-5936-4c6e-bf9c-31b37e7ad1d9","name":"Listen knowledge events","position":{"x":0,"y":0},"component_id":"PLAYBOOK_INTERNAL_DATA_STREAM","configuration":"{\\"create\\":true,\\"update\\":false,\\"delete\\":false,\\"filters\\":\\"{\\\\\\"mode\\\\\\":\\\\\\"and\\\\\\",\\\\\\"filters\\\\\\":[{\\\\\\"key\\\\\\":[\\\\\\"entity_type\\\\\\"],\\\\\\"operator\\\\\\":\\\\\\"eq\\\\\\",\\\\\\"values\\\\\\":[\\\\\\"Malware\\\\\\"],\\\\\\"mode\\\\\\":\\\\\\"or\\\\\\"}],\\\\\\"filterGroups\\\\\\":[]}\\"}"},{"id":"1ffa6c60-5dd6-4430-ad23-9ebffcfe3d49","name":"Send to notifier","position":{"x":0,"y":150},"component_id":"PLAYBOOK_NOTIFIER_COMPONENT","configuration":"{\\"notifiers\\":[\\"f4ee7b33-006a-4b0d-b57d-411ad288653d\\"],\\"authorized_members\\":[{\\"label\\":\\"admin@opencti.io\\",\\"value\\":\\"88ec0c6a-13ce-5e39-b486-354fe4a7084f\\",\\"type\\":\\"User\\"}]}"}],"links":[{"id":"70196975-86da-4ab5-8a56-352b82c281bc","from":{"id":"02f24be8-5936-4c6e-bf9c-31b37e7ad1d9","port":"out"},"to":{"id":"1ffa6c60-5dd6-4430-ad23-9ebffcfe3d49"}}]}',
  entity_type: 'Playbook',
} as unknown as BasicStoreCommon;

const instanceOfPlaybookListenPIR = {
  playbook_definition: '{"nodes":[{"id":"id1","name":"Listen PIR events","position":{"x":0,"y":0},"component_id":"PLAYBOOK_DATA_STREAM_PIR","configuration":"{\\"inPirFilters\\":[{\\"label\\":\\"Test playbook\\",\\"value\\":\\"id2\\",\\"type\\":\\"Pir\\"}],\\"create\\":true,\\"update\\":false,\\"delete\\":false,\\"filters\\":\\"{\\\\\\"mode\\\\\\":\\\\\\"and\\\\\\",\\\\\\"filters\\\\\\":[{\\\\\\"key\\\\\\":[\\\\\\"entity_type\\\\\\"],\\\\\\"operator\\\\\\":\\\\\\"eq\\\\\\",\\\\\\"values\\\\\\":[\\\\\\"Threat-Actor-Group\\\\\\"],\\\\\\"mode\\\\\\":\\\\\\"or\\\\\\"}],\\\\\\"filterGroups\\\\\\":[]}\\"}"},{"id":"id3","name":"Send to notifier","position":{"x":0,"y":150},"component_id":"PLAYBOOK_NOTIFIER_COMPONENT","configuration":"{\\"notifiers\\":[\\"id4\\"],\\"authorized_members\\":[{\\"label\\":\\"admin@opencti.io\\",\\"value\\":\\"id5\\",\\"type\\":\\"User\\"}]}"}],"links":[{"id":"id6","from":{"id":"id1","port":"out"},"to":{"id":"id3"}}]}',
  entity_type: 'Playbook',
} as unknown as BasicStoreCommon;

describe('Cache Manager', () => {
  describe('Function extractResolvedFiltersFromInstance()', () => {
    describe('Specific case of playbooks', () => {
      it('should return correct ids when listen knowledge events and selected entities', async () => {
        const expectedResult: any[] = ['id2', 'id3', 'id4', 'id5'];
        const result = extractResolvedFiltersFromInstance(instanceOfPlaybookListenKnowledgeWithSelectedEntities);
        expect(result).toEqual(expectedResult);
      });

      it('should return correct ids when listen knowledge events with no selected entities', async () => {
        const expectedResult: any[] = [];
        const result = extractResolvedFiltersFromInstance(instanceOfPlaybookListenKnowledgeWithNoSelectedEntities);
        expect(result).toEqual(expectedResult);
      });

      it('should return correct ids listening to PIR events', async () => {
        const expectedResult: any[] = ['id2'];
        const result = extractResolvedFiltersFromInstance(instanceOfPlaybookListenPIR);
        expect(result).toEqual(expectedResult);
      });

      it('should ignore malformed inPirFilters when listening to PIR events', async () => {
        const buildPlaybookListenPIR = (inPirFilters: unknown) => ({
          playbook_definition: JSON.stringify({
            nodes: [{
              id: 'id1',
              name: 'Listen PIR events',
              position: { x: 0, y: 0 },
              component_id: 'PLAYBOOK_DATA_STREAM_PIR',
              configuration: JSON.stringify({ inPirFilters, create: true, update: false, delete: false }),
            }],
            links: [],
          }),
          internal_id: 'playbook-id',
          entity_type: 'Playbook',
        } as unknown as BasicStoreCommon);
        const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
        try {
          // Well formatted or empty values: no warning
          expect(extractResolvedFiltersFromInstance(buildPlaybookListenPIR([{ value: 'id2' }]))).toEqual(['id2']);
          expect(extractResolvedFiltersFromInstance(buildPlaybookListenPIR([]))).toEqual([]);
          expect(extractResolvedFiltersFromInstance(buildPlaybookListenPIR(null))).toEqual([]);
          expect(warnSpy).not.toHaveBeenCalled();
          // Malformed values: ignored with a warning
          expect(extractResolvedFiltersFromInstance(buildPlaybookListenPIR('id2'))).toEqual([]);
          expect(extractResolvedFiltersFromInstance(buildPlaybookListenPIR({ value: 'id2' }))).toEqual([]);
          expect(extractResolvedFiltersFromInstance(buildPlaybookListenPIR(['id2', null, { value: 'id3' }]))).toEqual(['id3']);
          expect(warnSpy).toHaveBeenCalledTimes(3);
          expect(warnSpy).toHaveBeenLastCalledWith(expect.any(String), {
            playbook_id: 'playbook-id',
            node_id: 'id1',
          });
          // inPirFilters in a node that is not a "Listen PIR events" node: ignored without warning
          warnSpy.mockClear();
          const playbookWithInPirFiltersInOtherNode = {
            playbook_definition: JSON.stringify({
              nodes: [{
                id: 'id1',
                name: 'Listen knowledge events',
                position: { x: 0, y: 0 },
                component_id: 'PLAYBOOK_INTERNAL_DATA_STREAM',
                configuration: JSON.stringify({ inPirFilters: [{ value: 'id2' }, 'id3'] }),
              }],
              links: [],
            }),
            internal_id: 'playbook-id',
            entity_type: 'Playbook',
          } as unknown as BasicStoreCommon;
          expect(extractResolvedFiltersFromInstance(playbookWithInPirFiltersInOtherNode)).toEqual([]);
          expect(warnSpy).not.toHaveBeenCalled();
        } finally {
          warnSpy.mockRestore();
        }
      });
    });

    describe('Specific case of Pirs', () => {
      /**
       * Build a Pir instance whose rules hold the given filter groups.
       *
       * @param pirFilters The filters of the Pir.
       * @param rulesFilters The filters of each rule, one criterion per rule.
       * @returns A Pir instance as stored.
       */
      const buildPirInstance = (pirFilters: object, ...rulesFilters: object[]) => ({
        entity_type: 'Pir',
        pir_filters: JSON.stringify(pirFilters),
        pir_criteria: rulesFilters.map((filters) => ({
          id: 'criterion-id',
          weight: 1,
          subject_types: ['Malware'],
          mode: 'and',
          rules: [{ kind: 'entity', filters: JSON.stringify(filters) }],
        })),
      } as unknown as BasicStoreCommon);

      it('should return the ids of the filters of the Pir and of every rule of every criterion', async () => {
        const instance = buildPirInstance(
          { mode: 'and', filters: [{ key: ['objectLabel'], values: ['pir-label'] }], filterGroups: [] },
          { mode: 'and', filters: [{ key: ['toId'], values: ['rule-to'] }], filterGroups: [] },
          {
            mode: 'and',
            filters: [{ key: ['fromId'], values: ['rule-from'] }],
            filterGroups: [{ mode: 'or', filters: [{ key: ['objectMarking'], values: ['rule-marking'] }], filterGroups: [] }],
          },
        );

        expect(extractResolvedFiltersFromInstance(instance).sort()).toEqual([
          'pir-label',
          'rule-from',
          'rule-marking',
          'rule-to',
        ]);
      });

      it('should return the ids of the property scoring rules of the criteria, and none of the link or path ones', async () => {
        const instance = {
          entity_type: 'Pir',
          pir_filters: JSON.stringify({ mode: 'and', filters: [], filterGroups: [] }),
          pir_criteria: [{
            id: 'criterion-id',
            weight: 1,
            subject_types: ['Malware'],
            mode: 'and',
            rules: [{ kind: 'entity', filters: JSON.stringify({ mode: 'and', filters: [{ key: ['toId'], values: ['rule-to'] }], filterGroups: [] }) }],
            scoring_rules: [
              {
                id: 'scoring-property',
                points: 2,
                applies_to_type: null,
                condition: {
                  kind: 'property',
                  filters: JSON.stringify({ mode: 'and', filters: [{ key: ['objectLabel'], values: ['scoring-label'] }], filterGroups: [] }),
                },
              },
              {
                id: 'scoring-link',
                points: 1,
                applies_to_type: null,
                condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['link-target'] },
              },
              { id: 'scoring-broken', points: 1, applies_to_type: null, condition: { kind: 'property', filters: 'not a filter group' } },
            ],
          }],
        } as unknown as BasicStoreCommon;
        const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
        try {
          expect(extractResolvedFiltersFromInstance(instance).sort()).toEqual(['rule-to', 'scoring-label']);
          expect(warnSpy).toHaveBeenCalledTimes(1);
        } finally {
          warnSpy.mockRestore();
        }
      });

      it('should skip, with a warning, the criteria of the old shape and the rules whose filters cannot be parsed', async () => {
        const instance = {
          entity_type: 'Pir',
          internal_id: 'pir-id',
          pir_filters: JSON.stringify({ mode: 'and', filters: [{ key: ['objectLabel'], values: ['pir-label'] }], filterGroups: [] }),
          pir_criteria: [
            // Old shape: { filters, weight }, no rules.
            {
              filters: JSON.stringify({ mode: 'and', filters: [{ key: ['toId'], values: ['old-to'] }], filterGroups: [] }),
              weight: 1,
            },
            {
              id: 'criterion-id',
              weight: 1,
              subject_types: ['Malware'],
              mode: 'or',
              rules: [
                { kind: 'entity', filters: 'not a filter group' },
                { kind: 'entity', filters: JSON.stringify({ mode: 'and', filters: [{ key: ['fromId'], values: ['rule-from'] }], filterGroups: [] }) },
              ],
            },
          ],
        } as unknown as BasicStoreCommon;
        const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
        try {
          expect(extractResolvedFiltersFromInstance(instance).sort()).toEqual([
            'pir-label',
            'rule-from',
          ]);
          expect(warnSpy).toHaveBeenCalledTimes(2);
          expect(warnSpy.mock.calls[0][1]).toEqual({
            pir_id: 'pir-id',
            criterion_index: 0,
          });
          expect(warnSpy.mock.calls[1][1]).toMatchObject({
            pir_id: 'pir-id',
            criterion_index: 1,
            rule_index: 0,
          });
        } finally {
          warnSpy.mockRestore();
        }
      });
    });
  });
});
