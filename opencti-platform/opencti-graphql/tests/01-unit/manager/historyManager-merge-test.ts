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
  it('records absorbed entities of a merge and leaves out a change-of-type self-merge', () => {
    const crossTypeMerge = {
      type: 'merge',
      context: {
        sources: [stixObject('malware-1', 'Malware', 'Mimikatz')],
      },
    } as unknown as MergeEvent;
    expect(extractMergedSources(crossTypeMerge, 'tool-1')).toEqual([
      { id: 'malware-1', entity_type: 'Malware', entity_name: 'Mimikatz' },
    ]);

    // A change of type publishes a merge of the entity's previous identity into itself (same internal_id)
    const selfChangeType = {
      type: 'merge',
      context: {
        sources: [stixObject('entity-1', 'Malware', 'PsExec')],
      },
    } as unknown as MergeEvent;
    expect(extractMergedSources(selfChangeType, 'entity-1')).toEqual([]);
  });
});
