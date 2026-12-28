import { describe, expect, it } from 'vitest';
import { chunkIds, getOnDemandAttributes, toRowValues } from './extraColumnsValues';

describe('extraColumnsValues', () => {
  describe('getOnDemandAttributes', () => {
    it('lists each attribute of the displayed columns once, sorted, whatever the order of the columns', () => {
      const columns = [
        { visible: true, onDemandField: 'x_opencti_cf_score' },
        { visible: true, onDemandField: 'capabilities' },
        { visible: true, onDemandField: 'capabilities' },
        { visible: true, onDemandField: 'creator_id' },
      ];
      expect(getOnDemandAttributes(columns)).toEqual(['capabilities', 'creator_id', 'x_opencti_cf_score']);
      expect(getOnDemandAttributes([...columns].reverse())).toEqual(getOnDemandAttributes(columns));
    });

    it('ignores the hidden columns and the ones the query of the list fetches', () => {
      expect(getOnDemandAttributes([{ visible: false, onDemandField: 'capabilities' }, { visible: true }])).toEqual([]);
    });
  });

  describe('chunkIds', () => {
    it('splits the ids in groups of the given size', () => {
      expect(chunkIds(['a', 'b', 'c', 'd', 'e'], 2)).toEqual([['a', 'b'], ['c', 'd'], ['e']]);
    });

    it('gives no group for no id', () => {
      expect(chunkIds([], 25)).toEqual([]);
    });
  });

  describe('toRowValues', () => {
    const ref = (ref_id: string, name: string, color: string | null = null) => ({ ref_id, entity_type: 'Any', name, color });

    it('gives the values of their own and the custom fields under the name of the attribute', () => {
      expect(toRowValues([
        { name: 'capabilities', value: ['exfiltrates-data'], refs: null },
        { name: 'x_opencti_cf_score', value: 88, refs: null },
      ])).toEqual({ capabilities: ['exfiltrates-data'], x_opencti_cf_score: 88 });
    });

    it('gives the references of the registered columns in the shape the lists fetch them', () => {
      const row = toRowValues([
        { name: 'objectLabel', value: null, refs: [ref('l1', 'apt', '#ff0000')] },
        { name: 'objectMarking', value: null, refs: [ref('m1', 'TLP:GREEN', '#2e7d32')] },
        { name: 'createdBy', value: null, refs: [ref('o1', 'ACME')] },
        { name: 'creator_id', value: null, refs: [ref('u1', 'admin')] },
        { name: 'objectAssignee', value: null, refs: [ref('u2', 'analyst')] },
      ]);
      expect(row.objectLabel).toEqual([{ id: 'l1', value: 'apt', color: '#ff0000' }]);
      expect(row.objectMarking).toMatchObject([{ id: 'm1', definition: 'TLP:GREEN', x_opencti_color: '#2e7d32' }]);
      expect(row.createdBy).toEqual({ id: 'o1', name: 'ACME', entity_type: 'Any' });
      // The creators column reads the creators of the row.
      expect(row.creators).toEqual([{ id: 'u1', name: 'admin', entity_type: 'Any' }]);
      expect(row.objectAssignee).toEqual([{ id: 'u2', name: 'analyst', entity_type: 'Any' }]);
    });

    it('gives the other references as the backend gives them, and no author for none', () => {
      const row = toRowValues([
        { name: 'killChainPhases', value: null, refs: [ref('k1', 'persistence')] },
        { name: 'createdBy', value: null, refs: [] },
      ]);
      expect(row.killChainPhases).toEqual([ref('k1', 'persistence')]);
      expect(row.createdBy).toBeNull();
    });
  });
});
