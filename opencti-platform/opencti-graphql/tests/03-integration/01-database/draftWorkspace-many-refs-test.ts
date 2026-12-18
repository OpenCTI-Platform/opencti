import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { addVulnerability } from '../../../src/modules/vulnerability/vulnerability-domain';
import { addLabel } from '../../../src/domain/label';
import { deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { isDraftIndex } from '../../../src/database/utils';
import { executionContext } from '../../../src/utils/access';
import * as masterLock from '../../../src/lock/master-lock';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { EditOperation } from '../../../src/generated/graphql';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// #17833: in a draft, adding many refs (labels...) to a live entity indexes one relation per ref.
// Each relation used to copy its live side into the draft on its own (a lock and a load by id per relation),
// so an entity with thousands of labels took minutes to update in a draft.
describe('Draft update of a live entity with many refs', () => {
  const LABELS_COUNT = 30;
  let draftId: string;
  let draftContext: AuthContext;
  let vulnerabilityId: string;
  const labelIds: string[] = [];

  beforeAll(async () => {
    for (let i = 0; i < LABELS_COUNT; i += 1) {
      const label = await addLabel(testContext, ADMIN_USER, { value: `draft-many-refs-label-${i}` });
      labelIds.push(label.id);
    }
    const vulnerability = await addVulnerability(testContext, ADMIN_USER, { name: 'CVE-DRAFT-MANY-REFS' });
    vulnerabilityId = vulnerability.id;
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: 'Draft many refs test' });
    draftId = draft.id;
    draftContext = { ...executionContext('testing', ADMIN_USER), draft_context: draftId };
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    if (draftId) {
      await deleteElementById(testContext, ADMIN_USER, draftId, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
    if (vulnerabilityId) {
      await deleteElementById(testContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY);
    }
    for (let i = 0; i < labelIds.length; i += 1) {
      await deleteElementById(testContext, ADMIN_USER, labelIds[i], ENTITY_TYPE_LABEL);
    }
  });

  it('should resolve the draft copy of the live entity a constant number of times, not once per added ref', async () => {
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    await updateAttribute(draftContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY, [
      { key: 'objectLabel', value: labelIds, operation: EditOperation.Add },
    ]);
    const draftCopyLocks = lockSpy.mock.calls.filter(([ids]) => (ids as string[]).some((id) => id.startsWith('draft_copy_')));
    lockSpy.mockRestore();
    // One for the relations to the labels, one for the update of the entity itself: never one per label
    expect(draftCopyLocks.length).toBeLessThanOrEqual(2);

    const draftVulnerability = await storeLoadById<BasicStoreEntity>(draftContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY);
    expect(isDraftIndex(draftVulnerability._index)).toBe(true);
    expect([...((draftVulnerability as any)['object-label'] ?? [])].sort()).toEqual([...labelIds].sort());
  });
});
