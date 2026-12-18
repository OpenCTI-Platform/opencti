import { afterEach, describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import { applyGroup } from '../../../src/database/sequencer/sequencer-loop';
import { claimElement, clearClaims } from '../../../src/database/sequencer/sequencer-apply-claims';
import { buildIntent } from '../../../src/database/sequencer/sequencer-intent';
import type { CoalesceGroup } from '../../../src/database/sequencer/sequencer-batch-plan';
import { refusalReason } from '../../../src/database/sequencer/sequencer-apply-levels';
import { sequencerIdentityMap } from '../../../src/database/sequencer/sequencer-identity-map';
import { SequencerWriteBuffer, setCurrentWriteBuffer } from '../../../src/database/sequencer/sequencer-write-buffer';
import { SequencerRefChangeInBatchError, SEQUENCER_CONCURRENT_APPLY_KEY } from '../../../src/config/errors';
import type { AuthContext, AuthUser } from '../../../src/types/user';

// task 0050: the loop's apply of a group (sequencer-loop applyGroup) frees the elements its apply claimed once it has
// settled, whatever the way out; two applies running at once are told apart by their strip sinks.
const groupOf = (apply: (stripSink?: object[]) => Promise<any>): CoalesceGroup => ({
  leader: buildIntent({
    kind: 'entity',
    type: 'Malware',
    input: { name: 'claimed' },
    user: { id: 'u1', origin: { applicant_id: 'conn1' } } as unknown as AuthUser,
    context: {} as unknown as AuthContext,
    opts: {},
    candidateIds: [],
    apply,
  }),
  absorbed: [],
});
const run = (group: CoalesceGroup, onFailure: (group: CoalesceGroup, err: unknown) => void = () => {}) => applyGroup(group, [], [], [], onFailure, false);

describe('claims of an apply in the loop (task 0050)', () => {
  afterEach(() => {
    clearClaims();
    setCurrentWriteBuffer(null);
    sequencerIdentityMap.clearWritten();
    sequencerIdentityMap.evict(['own', 'nested']);
  });

  it('should free the claimed element once the apply succeeded', async () => {
    const ok = await run(groupOf(async (stripSink) => {
      expect(claimElement(stripSink!, 'x')).toBe(true);
      return null;
    }));
    expect(ok).toBe(true);
    expect(claimElement([], 'x'), 'free for the next applies').toBe(true);
  });

  it('should free the claimed element once the apply failed, even when the failure handler throws', async () => {
    const failing = groupOf(async (stripSink) => {
      claimElement(stripSink!, 'x');
      throw new Error('apply failed');
    });
    expect(await run(failing)).toBe(false);
    expect(claimElement([], 'x')).toBe(true);
    clearClaims();
    const throwingHandler = () => {
      throw new Error('handler failed');
    };
    await expect(run(failing, throwingHandler)).rejects.toThrow('handler failed');
    expect(claimElement([], 'x'), 'released in spite of the handler').toBe(true);
  });

  it('should refuse the second of two running applies meeting on one element, and keep the first one going', async () => {
    let open: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      open = resolve;
    });
    const failures: unknown[] = [];
    const holder = run(groupOf(async (stripSink) => {
      claimElement(stripSink!, 'x');
      await gate;
      return null;
    }));
    const second = run(groupOf(async (stripSink) => {
      if (!claimElement(stripSink!, 'x')) throw SequencerRefChangeInBatchError({ id: 'x', key: SEQUENCER_CONCURRENT_APPLY_KEY });
      return null;
    }), (_, err) => failures.push(err));
    expect(await second).toBe(false);
    expect(failures.map(refusalReason)).toEqual(['concurrent_apply']);
    expect(claimElement([], 'x'), 'still held by the running apply').toBe(false);
    open();
    expect(await holder).toBe(true);
    expect(claimElement([], 'x')).toBe(true);
  });

  // an apply upserting other elements than its result (nested: the observables an indicator creates): those count as
  // written in the batch once it buffered writes, its own result keeps the basis it hands
  const nestedApply = (write: boolean) => async (stripSink?: object[]) => {
    claimElement(stripSink!, 'own');
    claimElement(stripSink!, 'nested');
    if (write) getWrites().addIndexCall('stix_domain_objects', [{ internal_id: 'nested' }]);
    return { internal_id: 'own', standard_id: 'malware--own', entity_type: 'Malware', parent_types: ['Stix-Domain-Object'] };
  };
  let writes: SequencerWriteBuffer;
  const getWrites = () => writes;
  const armBatch = () => {
    writes = new SequencerWriteBuffer();
    setCurrentWriteBuffer(writes);
    sequencerIdentityMap.beginBatch(Date.now());
    ['own', 'nested'].forEach((id) => sequencerIdentityMap.ingestWithRefs({ internal_id: id, standard_id: `malware--${id}`, entity_type: 'Malware', parent_types: ['Stix-Domain-Object'] }));
  };

  it('should count the elements an apply claimed besides its result as written in the batch when it buffered writes', async () => {
    armBatch();
    expect(await run(groupOf(nestedApply(true)))).toBe(true);
    expect(sequencerIdentityMap.wasWrittenInBatch('nested')).toBe(true);
    expect(sequencerIdentityMap.hasWithRefs('nested'), 'its stale copy is no basis').toBe(false);
    expect(sequencerIdentityMap.hasWithRefs('own'), 'the result keeps its basis').toBe(true);
  });

  it('should leave them untouched when the apply buffered nothing', async () => {
    armBatch();
    expect(await run(groupOf(nestedApply(false)))).toBe(true);
    expect(sequencerIdentityMap.wasWrittenInBatch('nested')).toBe(false);
    expect(sequencerIdentityMap.hasWithRefs('nested')).toBe(true);
  });
});
