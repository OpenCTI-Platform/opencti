import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { addVulnerability } from '../../../src/modules/vulnerability/vulnerability-domain';
import { stixCoreObjectAddRelation } from '../../../src/domain/stixCoreObject';
import { deleteElementById } from '../../../src/database/middleware';
import { internalLoadById, storeLoadById } from '../../../src/database/middleware-loader';
import { elFindByIds, elLoadById, preferDraftCopyHits } from '../../../src/database/engine';
import { isDraftIndex, READ_INDEX_DRAFT_OBJECTS } from '../../../src/database/utils';
import { executionContext } from '../../../src/utils/access';
import { MARKING_TLP_AMBER_STRICT, MARKING_TLP_CLEAR } from '../../../src/schema/identifier';
import { RELATION_OBJECT_MARKING } from '../../../src/schema/stixRefRelationship';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreBase, BasicStoreEntity } from '../../../src/types/store';

// #21006: in a draft, raising the TLP of objects marked TLP:CLEAR turns the ADD into a REPLACE,
// which deletes the object-marking relation to TLP:CLEAR and creates the one to TLP:AMBER+STRICT.
// The relation sides were copied into the draft, the marking definitions included, so a later load
// by id of TLP:CLEAR in the draft found the live marking and its draft copy:
// "Id loading expect only one response" (hits 2).
describe('Draft marking replace on objects carrying a marking', () => {
  let draftId: string;
  let draftContext: AuthContext;
  let clearId: string;
  let amberStrictId: string;
  const vulnerabilityIds: string[] = [];

  beforeAll(async () => {
    const clear = await internalLoadById<BasicStoreBase>(testContext, ADMIN_USER, MARKING_TLP_CLEAR);
    const amberStrict = await internalLoadById<BasicStoreBase>(testContext, ADMIN_USER, MARKING_TLP_AMBER_STRICT);
    clearId = clear.internal_id;
    amberStrictId = amberStrict.internal_id;
    for (let i = 0; i < 3; i += 1) {
      const live = await addVulnerability(testContext, ADMIN_USER, { name: `CVE-DRAFT-MARKING-LIVE-${i}`, objectMarking: [clearId] });
      vulnerabilityIds.push(live.id);
    }
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: 'Draft marking replace test' });
    draftId = draft.id;
    draftContext = { ...executionContext('testing', ADMIN_USER), draft_context: draftId };
    for (let i = 0; i < 2; i += 1) {
      const inDraft = await addVulnerability(draftContext, ADMIN_USER, { name: `CVE-DRAFT-MARKING-DRAFT-${i}`, objectMarking: [clearId] });
      vulnerabilityIds.push(inDraft.id);
    }
  });

  afterAll(async () => {
    if (draftId) {
      await deleteElementById(testContext, ADMIN_USER, draftId, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
    for (let i = 0; i < vulnerabilityIds.length; i += 1) {
      const live = await storeLoadById(testContext, ADMIN_USER, vulnerabilityIds[i], ENTITY_TYPE_VULNERABILITY);
      if (live) {
        await deleteElementById(testContext, ADMIN_USER, vulnerabilityIds[i], ENTITY_TYPE_VULNERABILITY);
      }
    }
  });

  it('should overlapping marking raises in a draft all succeed', async () => {
    const input = { toId: amberStrictId, relationship_type: RELATION_OBJECT_MARKING };
    const results = await Promise.allSettled(vulnerabilityIds.map((id) => stixCoreObjectAddRelation(draftContext, ADMIN_USER, id, input)));
    const failures = results.filter((r) => r.status === 'rejected').map((r) => (r as PromiseRejectedResult).reason?.message);
    expect(failures).toEqual([]);
  });

  it('should every object carry TLP:AMBER+STRICT only in the draft', async () => {
    for (let i = 0; i < vulnerabilityIds.length; i += 1) {
      const inDraft = await storeLoadById<BasicStoreEntity>(draftContext, ADMIN_USER, vulnerabilityIds[i], ENTITY_TYPE_VULNERABILITY);
      expect(isDraftIndex(inDraft._index)).toBe(true);
      expect((inDraft as any)['object-marking']).toEqual([amberStrictId]);
    }
  });

  it('should the TLP:CLEAR marking definition have no document in the draft index', async () => {
    const draftDocs = await elFindByIds(testContext, ADMIN_USER, [clearId, amberStrictId], { indices: READ_INDEX_DRAFT_OBJECTS }) as BasicStoreBase[];
    const docsOfThisDraft = draftDocs.filter((doc) => ((doc as any).draft_ids ?? []).includes(draftId));
    expect(docsOfThisDraft).toEqual([]);
  });

  it('should a load by id of TLP:CLEAR in the draft find one live document', async () => {
    const hits = await elFindByIds(draftContext, ADMIN_USER, clearId) as BasicStoreBase[];
    expect(hits.length).toBe(1);
    const loaded = await elLoadById(draftContext, ADMIN_USER, clearId);
    expect(loaded?.internal_id).toBe(clearId);
    expect(isDraftIndex(loaded?._index)).toBe(false);
  });

  it('should a live hit and its draft copy resolve to the draft copy in a draft only', async () => {
    const live = { internal_id: 'id-1', _index: 'opencti_stix_domain_objects-000001' } as BasicStoreBase;
    const copy = { internal_id: 'id-1', _index: `${READ_INDEX_DRAFT_OBJECTS}-000001` } as BasicStoreBase;
    const other = { internal_id: 'id-2', _index: `${READ_INDEX_DRAFT_OBJECTS}-000001` } as BasicStoreBase;
    expect(preferDraftCopyHits(draftContext, ADMIN_USER, [live, copy])).toEqual([copy]);
    expect(preferDraftCopyHits(draftContext, ADMIN_USER, [copy, live])).toEqual([copy]);
    // Outside a draft, two copies, or two different ids stay a duplicate
    expect(preferDraftCopyHits(testContext, ADMIN_USER, [live, copy])).toEqual([live, copy]);
    expect(preferDraftCopyHits(draftContext, ADMIN_USER, [copy, copy])).toEqual([copy, copy]);
    expect(preferDraftCopyHits(draftContext, ADMIN_USER, [live, other])).toEqual([live, other]);
  });
});
