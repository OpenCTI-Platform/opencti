import { describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { buildEntityData, buildRelationData } from '../../../src/database/data-builder';
import { elCount, elDeleteElements, elFindByIds, elIndexElements, elMarkElementsAsDraftDelete, elPaginate } from '../../../src/database/engine';
import { storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { processDeleteOperation } from '../../../src/modules/deleteOperation/deleteOperation-domain';
import { type BasicStoreEntityDeleteOperation, ENTITY_TYPE_DELETE_OPERATION } from '../../../src/modules/deleteOperation/deleteOperation-types';
import { READ_DATA_INDICES, READ_ENTITIES_INDICES, READ_INDEX_INTERNAL_OBJECTS, READ_RELATIONSHIPS_INDICES } from '../../../src/database/utils';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_RELATED_TO } from '../../../src/schema/stixCoreRelationship';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../../../src/schema/stixMetaObject';
import { RELATION_CREATED_BY, RELATION_GRANTED_TO, RELATION_OBJECT_LABEL, RELATION_OBJECT_MARKING } from '../../../src/schema/stixRefRelationship';
import { ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';
import { ABSTRACT_BASIC_RELATIONSHIP } from '../../../src/schema/general';
import { FilterMode } from '../../../src/generated/graphql';
import type { BasicStoreBase } from '../../../src/types/store';
import type { AuthUser } from '../../../src/types/user';
import { generateInternalId } from '../../../src/schema/identifier';

type Built = { element: Record<string, any>; relations?: Record<string, any>[] };

// Everything is written at engine level: no stream event is generated, stream and sync counters are not impacted
const indexEntity = async (input: Record<string, any>) => {
  const { element, relations } = await buildEntityData(testContext, ADMIN_USER, input, input.entity_type) as Built;
  await elIndexElements(testContext, ADMIN_USER, input.entity_type, [element, ...(relations ?? [])]);
  return element;
};
const indexRelation = async (input: Record<string, any>) => {
  const { element, relations } = await buildRelationData(testContext, ADMIN_USER, input) as Built;
  await elIndexElements(testContext, ADMIN_USER, input.relationship_type, [element, ...(relations ?? [])]);
  return element;
};
const findLive = async (id: string) => elFindByIds(testContext, ADMIN_USER, [id], { indices: READ_DATA_INDICES }) as Promise<BasicStoreBase[]>;
const countConnectedRelations = (id: string) => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
  types: [ABSTRACT_BASIC_RELATIONSHIP],
  filters: { mode: FilterMode.And, filters: [{ key: ['connections'], nested: [{ key: 'internal_id', values: [id] }], values: [] }], filterGroups: [] },
});
// Uses the denormalized rel_created-by of the entities, the field the delete must clean up
const countAuthoredMalwares = (authorId: string) => elCount(testContext, ADMIN_USER, READ_ENTITIES_INDICES, {
  types: [ENTITY_TYPE_MALWARE],
  filters: { mode: FilterMode.And, filters: [{ key: ['createdBy'], values: [authorId] }], filterGroups: [] },
});

const MALWARES_COUNT = 7;
// Explicit ids, to control the order in which shares are read (by standard_id)
const FIRST_ID = '00000000-0000-4000-8000-000000000001';
const SECOND_ID = '00000000-0000-4000-8000-000000000002';
// An author with more relations than a page:
// - one created-by per malware,
// - a related-to between a malware and the author, itself authored: its created-by is connected to the author AND to the related-to
const createAuthorWithRelations = async (name: string, authorInput: Record<string, any> = {}) => {
  const author = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name, identity_class: 'organization', ...authorInput });
  const malwares = [];
  for (let i = 0; i < MALWARES_COUNT; i += 1) {
    malwares.push(await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: `${name} malware ${i}`, createdBy: author }));
  }
  const relatedTo = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwares[0], to: author, createdBy: author });
  const [loadedAuthor] = await findLive(author.internal_id);
  return { author: loadedAuthor, malwares, relatedTo };
};

describe('Batched delete of heavily-referenced elements', () => {
  it('should delete an author and all its relations page by page, cleaning up the elements that remain', async () => {
    const { author, malwares, relatedTo } = await createAuthorWithRelations('Batched delete author');
    expect(await countConnectedRelations(author.internal_id)).toBe(MALWARES_COUNT + 2);
    expect(await countAuthoredMalwares(author.internal_id)).toBe(MALWARES_COUNT);

    // Pages of 2: several pages for the author, and the created-by of the related-to is reached twice
    await elDeleteElements(testContext, ADMIN_USER, [author], { batchSize: 2 });

    expect(await findLive(author.internal_id)).toHaveLength(0);
    expect(await findLive(relatedTo.internal_id)).toHaveLength(0);
    expect(await countConnectedRelations(author.internal_id)).toBe(0);
    // The malwares remain, without the author in their denormalized created-by
    expect(await countAuthoredMalwares(author.internal_id)).toBe(0);
    for (let i = 0; i < malwares.length; i += 1) {
      expect(await findLive(malwares[i].internal_id)).toHaveLength(1);
    }

    // Cleanup
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, liveMalwares);
  });

  it('should refuse to move an element to the trash above the snapshot cap, without changing anything', async () => {
    const { author, malwares } = await createAuthorWithRelations('Trash capped author');

    const trashDelete = elDeleteElements(testContext, ADMIN_USER, [author], { forceDelete: false, maxSnapshotRelations: 3 });
    await expect(trashDelete).rejects.toThrow('Cannot move element to trash: too many related relations, delete it permanently');

    expect(await findLive(author.internal_id)).toHaveLength(1);
    expect(await countConnectedRelations(author.internal_id)).toBe(MALWARES_COUNT + 2);
    expect(await countAuthoredMalwares(author.internal_id)).toBe(MALWARES_COUNT);

    // A permanent delete is not capped
    await elDeleteElements(testContext, ADMIN_USER, [author], { forceDelete: true, maxSnapshotRelations: 3 });
    expect(await findLive(author.internal_id)).toHaveLength(0);
    expect(await countAuthoredMalwares(author.internal_id)).toBe(0);

    // Cleanup
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, liveMalwares);
  });

  it('should not write anything once the lock is lost', async () => {
    const { author, malwares } = await createAuthorWithRelations('Lock lost author');
    const controller = new AbortController();
    controller.abort();

    await expect(elDeleteElements(testContext, ADMIN_USER, [author], { batchSize: 2, signal: controller.signal })).rejects.toThrow();

    expect(await findLive(author.internal_id)).toHaveLength(1);
    expect(await countConnectedRelations(author.internal_id)).toBe(MALWARES_COUNT + 2);
    expect(await countAuthoredMalwares(author.internal_id)).toBe(MALWARES_COUNT);

    // Cleanup
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, [author, ...liveMalwares]);
  });

  it('should refuse a draft delete above the snapshot cap, before anything is copied to the draft', async () => {
    const { author, malwares } = await createAuthorWithRelations('Draft capped author');
    const draftContext = { ...testContext, draft_context: 'draft-delete-cap-test' };

    const draftDelete = elMarkElementsAsDraftDelete(draftContext, ADMIN_USER, [author], { batchSize: 2, maxSnapshotRelations: 3 });
    await expect(draftDelete).rejects.toThrow('Cannot delete element in draft: too many related relations, delete it outside the draft');

    expect(await findLive(author.internal_id)).toHaveLength(1);
    expect(await countConnectedRelations(author.internal_id)).toBe(MALWARES_COUNT + 2);

    // Cleanup
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, [author, ...liveMalwares]);
  });

  it('should refuse the delete of a user who cannot delete one of the relations, before deleting anything', async () => {
    const { author, malwares } = await createAuthorWithRelations('Restricted delete author');
    // Not a bypass user, and not the technical creator of the relations
    const userId = generateInternalId();
    const restrictedUser = { ...ADMIN_USER, id: userId, internal_id: userId, capabilities: [{ name: 'KNOWLEDGE' }], restrict_delete: true } as AuthUser;

    const restrictedDelete = elDeleteElements(testContext, restrictedUser, [author], { batchSize: 2 });
    await expect(restrictedDelete).rejects.toThrow('Restricted to delete this element (not the technical creator)');

    expect(await findLive(author.internal_id)).toHaveLength(1);
    expect(await countConnectedRelations(author.internal_id)).toBe(MALWARES_COUNT + 2);
    expect(await countAuthoredMalwares(author.internal_id)).toBe(MALWARES_COUNT);

    // Cleanup
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, [author, ...liveMalwares]);
  });

  it('should move to the trash a cascade exactly at the cap, each relation kept once', async () => {
    const { author, malwares } = await createAuthorWithRelations('Trash at cap author');
    // 9 distinct relations; the created-by of the related-to is reachable from the author and from the related-to
    const relationsCount = MALWARES_COUNT + 2;

    await elDeleteElements(testContext, ADMIN_USER, [author], { forceDelete: false, maxSnapshotRelations: relationsCount });

    expect(await findLive(author.internal_id)).toHaveLength(0);
    const filters = { mode: FilterMode.And, filters: [{ key: ['main_entity_id'], values: [author.internal_id] }], filterGroups: [] };
    const operations = await elPaginate(testContext, ADMIN_USER, READ_INDEX_INTERNAL_OBJECTS, {
      types: [ENTITY_TYPE_DELETE_OPERATION], filters, connectionFormat: false,
    }) as BasicStoreEntityDeleteOperation[];
    expect(operations).toHaveLength(1);
    expect(operations[0].deleted_elements).toHaveLength(relationsCount + 1);

    // Cleanup: purge the trash
    await processDeleteOperation(testContext, ADMIN_USER, operations[0].internal_id);
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, liveMalwares);
  });

  it('should keep the markings of an element until the element itself is deleted', async () => {
    const marking = await indexEntity({
      entity_type: ENTITY_TYPE_MARKING_DEFINITION, definition_type: 'TEST', definition: 'TEST:BATCHED-DELETE', x_opencti_order: 0, x_opencti_color: '#ffffff',
    });
    const { author, malwares } = await createAuthorWithRelations('Marked author', { objectMarking: [marking] });
    const countMarkingRelations = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_OBJECT_MARKING],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [author.internal_id] }], filterGroups: [] },
    });
    expect(await countMarkingRelations()).toBe(1);

    // The lock is lost after two pages: the delete stops in the middle of the cascade
    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 2) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await expect(elDeleteElements(testContext, ADMIN_USER, [author], { batchSize: 2, signal })).rejects.toThrow('Lock lost');
    expect(await findLive(author.internal_id)).toHaveLength(1);
    expect(await countConnectedRelations(author.internal_id)).toBeLessThan(MALWARES_COUNT + 3);
    // A retry still loads the author with its marking, so its delete event stays restricted
    expect(await countMarkingRelations()).toBe(1);

    // The retry deletes the author and its marking relation together
    await elDeleteElements(testContext, ADMIN_USER, [author], { batchSize: 2 });
    expect(await findLive(author.internal_id)).toHaveLength(0);
    expect(await countMarkingRelations()).toBe(0);
    expect(await findLive(marking.internal_id)).toHaveLength(1);

    // Cleanup
    const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    const [liveMarking] = await findLive(marking.internal_id);
    await elDeleteElements(testContext, ADMIN_USER, [...liveMalwares, liveMarking]);
  });

  it('should never leave a relation of the cascade without its markings, wherever the delete stops', async () => {
    const marking = await indexEntity({
      entity_type: ENTITY_TYPE_MARKING_DEFINITION, definition_type: 'TEST', definition: 'TEST:BATCHED-DELETE-RELATION', x_opencti_order: 0, x_opencti_color: '#ffffff',
    });
    for (let stopAfter = 1; stopAfter <= 5; stopAfter += 1) {
      const { author, malwares } = await createAuthorWithRelations(`Unmarked author ${stopAfter}`);
      // A marked relation of the cascade: its object-marking is a relation connected to it
      const markedRelation = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwares[1], to: author, objectMarking: [marking] });
      let checks = 0;
      const signal = { throwIfAborted: () => {
        checks += 1;
        if (checks > stopAfter) throw new Error('Lock lost');
      } } as unknown as AbortSignal;
      await elDeleteElements(testContext, ADMIN_USER, [author], { batchSize: 2, signal }).catch(() => {});
      const markingRelationsCount = await elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
        types: [RELATION_OBJECT_MARKING],
        filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [markedRelation.internal_id] }], filterGroups: [] },
      });
      if ((await findLive(markedRelation.internal_id)).length > 0) {
        expect(markingRelationsCount).toBe(1);
      }
      // Cleanup
      const [liveAuthor] = await findLive(author.internal_id);
      const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
      await elDeleteElements(testContext, ADMIN_USER, [...(liveAuthor ? [liveAuthor] : []), ...liveMalwares]);
    }
    const [liveMarking] = await findLive(marking.internal_id);
    await elDeleteElements(testContext, ADMIN_USER, [liveMarking]);
  });

  it('should load the endpoints of a relationship to delete with their security refs only', async () => {
    const marking = await indexEntity({
      entity_type: ENTITY_TYPE_MARKING_DEFINITION, definition_type: 'TEST', definition: 'TEST:BATCHED-DELETE-ENDPOINTS', x_opencti_order: 0, x_opencti_color: '#ffffff',
    });
    const author = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Endpoints author', identity_class: 'organization' });
    const malware = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Endpoints malware', createdBy: author, objectMarking: [marking] });
    const relation = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malware, to: author });

    const full = await storeLoadByIdWithRefs(testContext, ADMIN_USER, relation.internal_id) as any;
    expect(full.from.createdBy?.internal_id).toBe(author.internal_id);
    const forDelete = await storeLoadByIdWithRefs(testContext, ADMIN_USER, relation.internal_id, { endpointsSecurityRefsOnly: true }) as any;
    expect(forDelete.from.createdBy).toBeUndefined();
    expect(forDelete.from.objectMarking.map((m: any) => m.internal_id)).toEqual([marking.internal_id]);

    // Cleanup
    const live = await elFindByIds(testContext, ADMIN_USER, [malware.internal_id, author.internal_id, marking.internal_id], { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should never leave a sighting shared with the deleted organization without its sharing, wherever the delete stops', async () => {
    for (let stopAfter = 1; stopAfter <= 5; stopAfter += 1) {
      const { author: organization, malwares } = await createAuthorWithRelations(`Sharing organization ${stopAfter}`);
      // Sighted at the organization and shared with it: the granted ref of the sighting is connected to the organization too
      const sighting = await indexRelation({
        relationship_type: STIX_SIGHTING_RELATIONSHIP, from: malwares[2], to: organization, objectOrganization: [organization],
        first_seen: '2026-01-01T00:00:00.000Z', last_seen: '2026-01-02T00:00:00.000Z', attribute_count: 1,
      });
      const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
        types: [RELATION_GRANTED_TO],
        filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [sighting.internal_id] }], filterGroups: [] },
      });
      expect(await countGranted()).toBe(1);
      let checks = 0;
      const signal = { throwIfAborted: () => {
        checks += 1;
        if (checks > stopAfter) throw new Error('Lock lost');
      } } as unknown as AbortSignal;
      await elDeleteElements(testContext, ADMIN_USER, [organization], { batchSize: 2, signal }).catch(() => {});
      if ((await findLive(sighting.internal_id)).length > 0) {
        expect(await countGranted()).toBe(1);
      }
      // Cleanup
      const [liveOrganization] = await findLive(organization.internal_id);
      const liveMalwares = await elFindByIds(testContext, ADMIN_USER, malwares.map((m) => m.internal_id), { indices: READ_DATA_INDICES }) as BasicStoreBase[];
      await elDeleteElements(testContext, ADMIN_USER, [...(liveOrganization ? [liveOrganization] : []), ...liveMalwares]);
    }
  });

  it('should never leave a relation of a relation shared with the deleted organization without its sharing', async () => {
    const organization = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Two levels organization', identity_class: 'organization' });
    const malwareA = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Two levels malware A' });
    const malwareB = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Two levels malware B' });
    // R1, a sighting at the organization: its sighting-- id sorts after the relationship-meta-- id of the granted ref of R2,
    // which is read first
    const r1 = await indexRelation({
      relationship_type: STIX_SIGHTING_RELATIONSHIP, from: malwareA, to: organization,
      first_seen: '2026-01-01T00:00:00.000Z', last_seen: '2026-01-02T00:00:00.000Z', attribute_count: 1,
    });
    // R2 targets R1 and is shared with the organization
    const r2 = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareB, to: r1, objectOrganization: [organization] });
    const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_GRANTED_TO],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [r2.internal_id] }], filterGroups: [] },
    });
    expect(await countGranted()).toBe(1);

    // One relation per page, the lock is lost after the first page
    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await expect(elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1, signal })).rejects.toThrow('Lock lost');
    if ((await findLive(r2.internal_id)).length > 0) {
      expect(await countGranted()).toBe(1);
    }

    // Cleanup
    const ids = [organization.internal_id, malwareA.internal_id, malwareB.internal_id];
    const live = await elFindByIds(testContext, ADMIN_USER, ids, { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the sharing of a relation of a relation when both shares are read on the same page', async () => {
    const organization = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Same page organization', identity_class: 'organization' });
    const malwareA = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Same page malware A' });
    const malwareB = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Same page malware B' });
    // R1, a sighting at the organization, and R2 targeting R1: both shared with the organization.
    // With pages of two, the two granted refs (relationship-meta-- ids) form the first page, before R1 (sighting-- id).
    const r1 = await indexRelation({
      relationship_type: STIX_SIGHTING_RELATIONSHIP, from: malwareA, to: organization, objectOrganization: [organization],
      first_seen: '2026-01-01T00:00:00.000Z', last_seen: '2026-01-02T00:00:00.000Z', attribute_count: 1,
    });
    const r2 = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareB, to: r1, objectOrganization: [organization] });
    const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_GRANTED_TO],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [r2.internal_id] }], filterGroups: [] },
    });
    expect(await countGranted()).toBe(1);

    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await expect(elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 2, signal })).rejects.toThrow('Lock lost');
    if ((await findLive(r2.internal_id)).length > 0) {
      expect(await countGranted()).toBe(1);
    }

    // Cleanup
    const ids = [organization.internal_id, malwareA.internal_id, malwareB.internal_id];
    const live = await elFindByIds(testContext, ADMIN_USER, ids, { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the sharing of the end of a long chain of relations shared with the deleted organization', async () => {
    const organization = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Long chain organization', identity_class: 'organization' });
    const malware = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Long chain malware' });
    // R1, a sighting at the organization, then R2 targeting R1, and so on up to R6, shared with the organization
    let previous = await indexRelation({
      relationship_type: STIX_SIGHTING_RELATIONSHIP, from: malware, to: organization,
      first_seen: '2026-01-01T00:00:00.000Z', last_seen: '2026-01-02T00:00:00.000Z', attribute_count: 1,
    });
    for (let level = 2; level <= 5; level += 1) {
      previous = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malware, to: previous });
    }
    const r6 = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malware, to: previous, objectOrganization: [organization] });
    const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_GRANTED_TO],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [r6.internal_id] }], filterGroups: [] },
    });
    expect(await countGranted()).toBe(1);

    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await expect(elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1, signal })).rejects.toThrow('Lock lost');
    if ((await findLive(r6.internal_id)).length > 0) {
      expect(await countGranted()).toBe(1);
    }

    // Cleanup
    const live = await elFindByIds(testContext, ADMIN_USER, [organization.internal_id, malware.internal_id], { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the labels of an element until the element itself is deleted', async () => {
    const label = await indexEntity({ entity_type: ENTITY_TYPE_LABEL, value: 'batched-delete-label', color: '#ffffff' });
    // The label is the only relation of the author: without holding it back, it is the first page deleted
    const author = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Labeled author', identity_class: 'organization', objectLabel: [label] });
    const countLabelRelations = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_OBJECT_LABEL],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [author.internal_id] }], filterGroups: [] },
    });
    expect(await countLabelRelations()).toBe(1);

    // The lock is lost after the first write: a live author must still have its label, which label-filtered streams match on
    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await elDeleteElements(testContext, ADMIN_USER, [author as BasicStoreBase], { batchSize: 1, signal }).catch(() => {});
    if ((await findLive(author.internal_id)).length > 0) {
      expect(await countLabelRelations()).toBe(1);
    }

    // Cleanup
    const live = await elFindByIds(testContext, ADMIN_USER, [author.internal_id, label.internal_id], { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should delete the refs of the refs of a deleted element', async () => {
    const marking = await indexEntity({
      entity_type: ENTITY_TYPE_MARKING_DEFINITION, definition_type: 'TEST', definition: 'TEST:BATCHED-DELETE-NESTED', x_opencti_order: 0, x_opencti_color: '#ffffff',
    });
    const author = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Nested refs author', identity_class: 'organization' });
    const malware = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Nested refs malware' });
    // The created-by of the malware has a marking of its own
    const createdBy = await indexRelation({ relationship_type: RELATION_CREATED_BY, from: malware, to: author });
    await indexRelation({ relationship_type: RELATION_OBJECT_MARKING, from: createdBy, to: marking });
    const countNestedMarkings = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_OBJECT_MARKING],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [createdBy.internal_id] }], filterGroups: [] },
    });
    expect(await countNestedMarkings()).toBe(1);

    const [liveMalware] = await findLive(malware.internal_id);
    await elDeleteElements(testContext, ADMIN_USER, [liveMalware], { batchSize: 1 });

    expect(await findLive(malware.internal_id)).toHaveLength(0);
    expect(await findLive(createdBy.internal_id)).toHaveLength(0);
    expect(await countNestedMarkings()).toBe(0);

    // Cleanup
    const live = await elFindByIds(testContext, ADMIN_USER, [author.internal_id, marking.internal_id], { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should delete the share of a relation outside the cascade, and keep that relation', async () => {
    const organization = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Outside share organization', identity_class: 'organization' });
    const malwareA = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Outside share malware A' });
    const malwareB = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Outside share malware B' });
    // A chain of relations that never reaches the organization, the last one shared with it
    let previous = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareA, to: malwareB });
    for (let level = 2; level <= 3; level += 1) {
      previous = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareA, to: previous });
    }
    const shared = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareB, to: previous, objectOrganization: [organization] });
    const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_GRANTED_TO],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [shared.internal_id] }], filterGroups: [] },
    });
    expect(await countGranted()).toBe(1);

    await elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1 });

    expect(await findLive(organization.internal_id)).toHaveLength(0);
    expect(await countGranted()).toBe(0);
    expect(await findLive(shared.internal_id)).toHaveLength(1);

    // Cleanup
    const live = await elFindByIds(testContext, ADMIN_USER, [malwareA.internal_id, malwareB.internal_id], { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the share of a relation hanging on a ref of the deleted element until that relation is deleted', async () => {
    const label = await indexEntity({ entity_type: ENTITY_TYPE_LABEL, value: 'batched-delete-hanging', color: '#ffffff' });
    const organization = await indexEntity({
      entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Hanging organization', identity_class: 'organization', objectLabel: [label],
    });
    const malware = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Hanging malware' });
    const labelRelation = (await elPaginate(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_OBJECT_LABEL],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [organization.internal_id] }], filterGroups: [] },
      connectionFormat: false,
    }) as BasicStoreBase[])[0];
    // R targets the label ref of the organization, and is shared with the organization
    const r = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malware, to: labelRelation, objectOrganization: [organization] });
    const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_GRANTED_TO],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [r.internal_id] }], filterGroups: [] },
    });
    expect(await countGranted()).toBe(1);

    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1, signal }).catch(() => {});
    if ((await findLive(r.internal_id)).length > 0) {
      expect(await countGranted()).toBe(1);
    }

    // Cleanup
    const ids = [organization.internal_id, malware.internal_id, label.internal_id];
    const live = await elFindByIds(testContext, ADMIN_USER, ids, { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the share of a relation hanging on a nested ref of the deleted element until that relation is deleted', async () => {
    const marking = await indexEntity({
      entity_type: ENTITY_TYPE_MARKING_DEFINITION, definition_type: 'TEST', definition: 'TEST:BATCHED-DELETE-NESTED-HANGING', x_opencti_order: 0, x_opencti_color: '#ffffff',
    });
    const label = await indexEntity({ entity_type: ENTITY_TYPE_LABEL, value: 'batched-delete-nested-hanging', color: '#ffffff' });
    const organization = await indexEntity({
      entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Nested hanging organization', identity_class: 'organization', objectLabel: [label],
    });
    const malware = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Nested hanging malware' });
    const [labelRelation] = await elPaginate(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_OBJECT_LABEL],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [organization.internal_id] }], filterGroups: [] },
      connectionFormat: false,
    }) as BasicStoreBase[];
    // The label ref of the organization has a marking ref N; R targets N and is shared with the organization
    const nestedMarking = await indexRelation({ relationship_type: RELATION_OBJECT_MARKING, from: labelRelation, to: marking });
    const r = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malware, to: nestedMarking, objectOrganization: [organization] });
    const countGranted = () => elCount(testContext, ADMIN_USER, READ_RELATIONSHIPS_INDICES, {
      types: [RELATION_GRANTED_TO],
      filters: { mode: FilterMode.And, filters: [{ key: ['fromId'], values: [r.internal_id] }], filterGroups: [] },
    });
    expect(await countGranted()).toBe(1);

    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1, signal }).catch(() => {});
    if ((await findLive(r.internal_id)).length > 0) {
      expect(await countGranted()).toBe(1);
    }

    // Cleanup
    const ids = [organization.internal_id, malware.internal_id, label.internal_id, marking.internal_id];
    const live = await elFindByIds(testContext, ADMIN_USER, ids, { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the share of a relation hanging on another share of the deleted organization until that relation is deleted', async () => {
    const organization = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Shares organization', identity_class: 'organization' });
    const malwareA = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Shares malware A' });
    const malwareB = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Shares malware B' });
    // X, outside the cascade, is shared with the organization by D2
    const x = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareA, to: malwareB });
    const d2 = await indexRelation({ relationship_type: RELATION_GRANTED_TO, from: x, to: organization, standard_id: `relationship-meta--${SECOND_ID}` });
    // R targets D2 and is shared with the organization by D1, whose id sorts first: D1 is released before D2
    const r = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareB, to: d2 });
    const d1 = await indexRelation({ relationship_type: RELATION_GRANTED_TO, from: r, to: organization, standard_id: `relationship-meta--${FIRST_ID}` });

    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1, signal }).catch(() => {});
    if ((await findLive(r.internal_id)).length > 0) {
      expect(await findLive(d1.internal_id)).toHaveLength(1);
    }

    // Cleanup
    const ids = [organization.internal_id, malwareA.internal_id, malwareB.internal_id];
    const live = await elFindByIds(testContext, ADMIN_USER, ids, { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });

  it('should keep the share of a relation hanging on a ref of another share of the deleted organization until that relation is deleted', async () => {
    const marking = await indexEntity({
      entity_type: ENTITY_TYPE_MARKING_DEFINITION, definition_type: 'TEST', definition: 'TEST:BATCHED-DELETE-DEFERRED-NESTED', x_opencti_order: 0, x_opencti_color: '#ffffff',
    });
    const organization = await indexEntity({ entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'Deferred nested organization', identity_class: 'organization' });
    const malwareA = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Deferred nested malware A' });
    const malwareB = await indexEntity({ entity_type: ENTITY_TYPE_MALWARE, name: 'Deferred nested malware B' });
    // X, outside the cascade, is shared with the organization by D2, and D2 has a marking ref N
    const x = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareA, to: malwareB });
    const d2 = await indexRelation({ relationship_type: RELATION_GRANTED_TO, from: x, to: organization, standard_id: `relationship-meta--${SECOND_ID}` });
    const n = await indexRelation({ relationship_type: RELATION_OBJECT_MARKING, from: d2, to: marking });
    // R targets N and is shared with the organization by D1, released before D2
    const r = await indexRelation({ relationship_type: RELATION_RELATED_TO, from: malwareB, to: n });
    const d1 = await indexRelation({ relationship_type: RELATION_GRANTED_TO, from: r, to: organization, standard_id: `relationship-meta--${FIRST_ID}` });

    let checks = 0;
    const signal = { throwIfAborted: () => {
      checks += 1;
      if (checks > 1) throw new Error('Lock lost');
    } } as unknown as AbortSignal;
    await elDeleteElements(testContext, ADMIN_USER, [organization as BasicStoreBase], { batchSize: 1, signal }).catch(() => {});
    if ((await findLive(r.internal_id)).length > 0) {
      expect(await findLive(d1.internal_id)).toHaveLength(1);
    }

    // Cleanup
    const ids = [organization.internal_id, malwareA.internal_id, malwareB.internal_id, marking.internal_id];
    const live = await elFindByIds(testContext, ADMIN_USER, ids, { indices: READ_DATA_INDICES }) as BasicStoreBase[];
    await elDeleteElements(testContext, ADMIN_USER, live);
  });
});
