import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/python/pythonBridge', () => ({}));

import { extractMergedSources } from '../../../src/manager/historyManager';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import type { MergeEvent } from '../../../src/types/event';

const stixObject = (id: string, type: string, name: string) => ({
  id: `${type.toLowerCase()}--${id}`,
  type: type.toLowerCase(),
  name,
  extensions: {
    [STIX_EXT_OCTI]: { id, type },
  },
});

describe('RFC-OCTI-0013/TST-006 historyManager merged_sources (AC-022)', () => {
  it('records the absorbed entity of a merge across types only', () => {
    const crossTypeMerge = {
      type: 'merge',
      context: {
        sources: [stixObject('malware-1', 'Malware', 'Mimikatz')],
      },
    } as unknown as MergeEvent;
    expect(extractMergedSources(crossTypeMerge, { id: 'tool-1', type: 'Tool' })).toEqual([
      { id: 'malware-1', entity_type: 'Malware', entity_name: 'Mimikatz' },
    ]);

    // Two entities of the same type: the entry of today's merge stays as it is
    expect(extractMergedSources(crossTypeMerge, { id: 'malware-2', type: 'Malware' })).toEqual([]);

    // A change of type publishes a merge of the entity's previous identity into itself (same internal_id)
    const selfChangeType = {
      type: 'merge',
      context: {
        sources: [stixObject('entity-1', 'Malware', 'PsExec')],
      },
    } as unknown as MergeEvent;
    expect(extractMergedSources(selfChangeType, { id: 'entity-1', type: 'Tool' })).toEqual([]);
  });
});
