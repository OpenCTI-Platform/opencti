import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../utils/testQuery';
import { addOrganization } from '../../src/modules/organization/organization-domain';
import { addIntrusionSet } from '../../src/domain/intrusionSet';
import { stixObjectMerge } from '../../src/domain/stix';
import { createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../src/database/middleware';
import { fullRelationsList, storeLoadById } from '../../src/database/middleware-loader';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../src/modules/organization/organization-types';
import { ENTITY_TYPE_INTRUSION_SET } from '../../src/schema/stixDomainObject';
import { RELATION_TARGETS } from '../../src/schema/stixCoreRelationship';
import type { BasicStoreEntity, BasicStoreRelation, StoreObject } from '../../src/types/store';

interface SharingRefs {
  objectOrganization?: BasicStoreEntity[];
}
type SharedObject = StoreObject & SharingRefs;

// Issue #21445: the merge only loads the relationships of the target that can duplicate one of the sources
describe('Organization merge', () => {
  let target: BasicStoreEntity;
  let source: BasicStoreEntity;
  let onBoth: BasicStoreEntity;
  let onTarget: BasicStoreEntity;
  let onSource: BasicStoreEntity;

  const sharedWith = async (id: string) => {
    const element = await storeLoadByIdWithRefs<SharedObject>(testContext, ADMIN_USER, id);
    return (element?.objectOrganization ?? []).map((organization) => organization.internal_id);
  };

  const addSharedIntrusionSet = (name: string, organizations: BasicStoreEntity[]) => {
    const objectOrganization = organizations.map((organization) => organization.id);
    return addIntrusionSet(testContext, ADMIN_USER, { name, objectOrganization });
  };

  beforeAll(async () => {
    target = await addOrganization(testContext, ADMIN_USER, { name: 'Organization merge target' });
    source = await addOrganization(testContext, ADMIN_USER, { name: 'Organization merge source' });
    onBoth = await addSharedIntrusionSet('Organization merge on both', [target, source]);
    onTarget = await addSharedIntrusionSet('Organization merge on target', [target]);
    onSource = await addSharedIntrusionSet('Organization merge on source', [source]);
    const targetings = [[onBoth, target], [onBoth, source], [onTarget, target], [onSource, source]];
    for (const [from, to] of targetings) {
      await createRelation(testContext, ADMIN_USER, { fromId: from.id, toId: to.id, relationship_type: RELATION_TARGETS });
    }
  });

  afterAll(async () => {
    for (const intrusionSet of [onBoth, onTarget, onSource]) {
      await deleteElementById(testContext, ADMIN_USER, intrusionSet.id, ENTITY_TYPE_INTRUSION_SET);
    }
    // The source only remains when the merge failed
    for (const organization of [target, source]) {
      if (await storeLoadById(testContext, ADMIN_USER, organization.id, ENTITY_TYPE_IDENTITY_ORGANIZATION)) {
        await deleteElementById(testContext, ADMIN_USER, organization.id, ENTITY_TYPE_IDENTITY_ORGANIZATION);
      }
    }
  });

  it('moves relationships and sharing to the target without duplicating them', async () => {
    await stixObjectMerge(testContext, ADMIN_USER, target.id, [source.id]);
    const relations = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, RELATION_TARGETS, { toId: target.internal_id });
    const origins = relations.map((relation) => relation.fromId).sort();
    expect(origins).toEqual([onBoth.internal_id, onTarget.internal_id, onSource.internal_id].sort());
    for (const intrusionSet of [onBoth, onTarget, onSource]) {
      expect(await sharedWith(intrusionSet.id)).toEqual([target.internal_id]);
    }
  });
});
