import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { addVulnerability } from '../../../src/modules/vulnerability/vulnerability-domain';
import { deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { isDraftIndex } from '../../../src/database/utils';
import { executionContext } from '../../../src/utils/access';
import * as masterLock from '../../../src/lock/master-lock';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../../../src/schema/stixMetaObject';
import { MARKING_TLP_AMBER, MARKING_TLP_AMBER_STRICT, MARKING_TLP_CLEAR, MARKING_TLP_GREEN } from '../../../src/schema/identifier';
import { EditOperation } from '../../../src/generated/graphql';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// #17833: in a draft, adding many refs to a live entity indexes one relation per ref.
// Each relation used to copy its live side into the draft on its own (a lock and a load by id per relation),
// so an entity with many refs took minutes to update in a draft.
// Markings are used here (not labels) because creating labels would add events to the shared raw stream tests.
describe('Draft update of a live entity with many refs', () => {
  let draftId: string;
  let draftContext: AuthContext;
  let vulnerabilityId: string;
  let markingIds: string[];

  beforeAll(async () => {
    const markings = await Promise.all(
      [MARKING_TLP_CLEAR, MARKING_TLP_GREEN, MARKING_TLP_AMBER, MARKING_TLP_AMBER_STRICT].map((standardId) =>
        storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, standardId, ENTITY_TYPE_MARKING_DEFINITION),
      ),
    );
    markingIds = markings.map((marking) => marking.id);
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
  });

  it('should resolve the draft copy of the live entity a constant number of times, not once per added ref', async () => {
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    await updateAttribute(draftContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY, [
      { key: 'objectMarking', value: markingIds, operation: EditOperation.Add },
    ]);
    const draftCopyLocks = lockSpy.mock.calls.filter(([ids]) => (ids as string[]).some((id) => id.startsWith('draft_copy_')));
    lockSpy.mockRestore();
    // One for the relations to the markings, one for the update of the entity itself: never one per marking
    expect(draftCopyLocks.length).toBeLessThanOrEqual(2);

    const draftVulnerability = await storeLoadById<BasicStoreEntity>(draftContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY);
    expect(isDraftIndex(draftVulnerability._index)).toBe(true);
    // OpenCTI keeps one TLP marking per entity, so only some of the requested markings are stored: check they are all requested ones
    const storedMarkingIds: string[] = (draftVulnerability as any)['object-marking'] ?? [];
    expect(storedMarkingIds.length).toBeGreaterThan(0);
    expect(markingIds).toEqual(expect.arrayContaining(storedMarkingIds));
  });
});
