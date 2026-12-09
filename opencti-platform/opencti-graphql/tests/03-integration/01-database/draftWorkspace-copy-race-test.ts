import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { addVulnerability } from '../../../src/modules/vulnerability/vulnerability-domain';
import { addLabel } from '../../../src/domain/label';
import { deleteElementById } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { elUpdateElement } from '../../../src/database/engine';
import { isDraftIndex } from '../../../src/database/utils';
import { executionContext } from '../../../src/utils/access';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreBase, BasicStoreEntity } from '../../../src/types/store';

// Two concurrent updates of the same live entity in a draft: the first one copies the entity
// into the draft, the second one still holds the live version of the entity.
// The update of the second one must not write the full loaded element into the draft copy:
// the loaded element carries keys rebuilt from rel_* fields (object-label, has...)
// that the strict mapping rejects.
describe('Draft copy of a live element updated concurrently', () => {
  let draftId: string;
  let draftContext: AuthContext;
  let labelId: string;
  let vulnerabilityId: string;
  let liveVulnerability: BasicStoreEntity;

  beforeAll(async () => {
    const label = await addLabel(testContext, ADMIN_USER, { value: 'draft-copy-race-label' });
    labelId = label.id;
    const vulnerability = await addVulnerability(testContext, ADMIN_USER, { name: 'CVE-DRAFT-COPY-RACE', objectLabel: [labelId] });
    vulnerabilityId = vulnerability.id;
    liveVulnerability = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY);
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: 'Draft copy race test' });
    draftId = draft.id;
    draftContext = { ...executionContext('testing', ADMIN_USER), draft_context: draftId };
  });

  afterAll(async () => {
    if (draftId) {
      await deleteElementById(testContext, ADMIN_USER, draftId, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
    if (vulnerabilityId) {
      await deleteElementById(testContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY);
    }
    if (labelId) {
      await deleteElementById(testContext, ADMIN_USER, labelId, ENTITY_TYPE_LABEL);
    }
  });

  // Same partial instance as updateAttributeMetaResolved builds for an AddLabel: only the impacted attributes
  const buildPartialLiveUpdate = (): BasicStoreBase => ({
    _index: liveVulnerability._index,
    _id: liveVulnerability._id,
    internal_id: liveVulnerability.internal_id,
    entity_type: liveVulnerability.entity_type,
    i_attributes: [{ name: 'objectLabel', updated_at: new Date().toISOString(), confidence: 100, user_id: ADMIN_USER.internal_id }],
  } as unknown as BasicStoreBase);

  it('should the live element have a rel_ ref loaded as a relation type key', async () => {
    expect(isDraftIndex(liveVulnerability._index)).toBe(false);
    expect((liveVulnerability as any)['object-label']).toEqual([labelId]);
  });

  it('should the first update copy the live element into the draft', async () => {
    await elUpdateElement(draftContext, ADMIN_USER, buildPartialLiveUpdate());
    const draftVersion = await storeLoadById<BasicStoreEntity>(draftContext, ADMIN_USER, vulnerabilityId, ENTITY_TYPE_VULNERABILITY);
    expect(isDraftIndex(draftVersion._index)).toBe(true);
  });

  it('should an update holding the live version succeed once the element is already copied into the draft', async () => {
    await expect(elUpdateElement(draftContext, ADMIN_USER, buildPartialLiveUpdate())).resolves.toBeDefined();
  });
});
