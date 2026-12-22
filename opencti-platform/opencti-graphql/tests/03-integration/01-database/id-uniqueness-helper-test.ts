import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { elDelete, elIndex } from '../../../src/database/engine';
import { INDEX_STIX_DOMAIN_OBJECTS, INDEX_INTERNAL_OBJECTS } from '../../../src/database/utils';
import { ENTITY_TYPE_ATTACK_PATTERN } from '../../../src/schema/stixDomainObject';
import { type DuplicatedId, findDuplicatedIds } from '../../utils/idUniquenessHelper';

interface IndexedTestDocument {
  index: string;
  internal_id: string;
}

describe('findDuplicatedIds', () => {
  // Indexed directly in ES to bypass the upsert/deduplication logic that normally prevents these states.
  const baseDoc = {
    entity_type: ENTITY_TYPE_ATTACK_PATTERN,
    parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object', ENTITY_TYPE_ATTACK_PATTERN],
    base_type: 'ENTITY',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  const sameInternalId = uuidv4();
  const sharedStandardId = `attack-pattern--${uuidv4()}`;
  const selfReferencingStandardId = `attack-pattern--${uuidv4()}`;
  const twoIndicesDoc = { ...baseDoc, internal_id: sameInternalId, standard_id: `attack-pattern--${uuidv4()}`, name: 'Same internal id' };
  const standardIdOwner = { ...baseDoc, internal_id: uuidv4(), standard_id: sharedStandardId, name: 'Standard id owner' };
  const stixIdHolder = {
    ...baseDoc,
    internal_id: uuidv4(),
    standard_id: `attack-pattern--${uuidv4()}`,
    x_opencti_stix_ids: [sharedStandardId],
    name: 'Stix id holder',
  };
  const selfReferencingDoc = {
    ...baseDoc,
    internal_id: uuidv4(),
    standard_id: selfReferencingStandardId,
    x_opencti_stix_ids: [selfReferencingStandardId],
    name: 'Own standard id in stix ids',
  };
  const indexedDocuments: IndexedTestDocument[] = [
    { index: INDEX_STIX_DOMAIN_OBJECTS, internal_id: twoIndicesDoc.internal_id },
    { index: INDEX_INTERNAL_OBJECTS, internal_id: twoIndicesDoc.internal_id },
    { index: INDEX_STIX_DOMAIN_OBJECTS, internal_id: standardIdOwner.internal_id },
    { index: INDEX_STIX_DOMAIN_OBJECTS, internal_id: stixIdHolder.internal_id },
    { index: INDEX_STIX_DOMAIN_OBJECTS, internal_id: selfReferencingDoc.internal_id },
  ];
  let testDuplicates: DuplicatedId[] = [];

  beforeAll(async () => {
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, twoIndicesDoc);
    await elIndex(INDEX_INTERNAL_OBJECTS, twoIndicesDoc);
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, standardIdOwner);
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, stixIdHolder);
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, selfReferencingDoc);
    const testIds = new Set([sameInternalId, sharedStandardId, selfReferencingStandardId]);
    const duplicated = await findDuplicatedIds();
    testDuplicates = duplicated.filter((duplicatedId) => testIds.has(duplicatedId.id));
  });

  afterAll(async () => {
    await Promise.all(indexedDocuments.map((document) => elDelete(document.index, document.internal_id).catch(() => {})));
    // Teardown asserts the whole platform, so the test data must be gone before it runs.
    const remaining = await findDuplicatedIds();
    expect(remaining.filter((duplicatedId) => duplicatedId.id === sameInternalId || duplicatedId.id === sharedStandardId)).toEqual([]);
  });

  it('should report the same internal_id indexed in two indices', () => {
    const duplicated = testDuplicates.find((duplicatedId) => duplicatedId.id === sameInternalId);
    // ES returns the concrete index behind the alias, such as <alias>-000001
    const copyIndices = duplicated?.copies.map((copy) => copy.index.replace(/-\d+$/, '')).sort();
    expect(copyIndices).toEqual([INDEX_STIX_DOMAIN_OBJECTS, INDEX_INTERNAL_OBJECTS].sort());
  });

  it('should report a standard_id also stored in the stix ids of another document', () => {
    const duplicated = testDuplicates.find((duplicatedId) => duplicatedId.id === sharedStandardId);
    expect(duplicated?.copies.map((copy) => copy.internal_id).sort()).toEqual([standardIdOwner.internal_id, stixIdHolder.internal_id].sort());
  });

  it('should not report a document whose own standard_id is in its stix ids', () => {
    expect(testDuplicates.find((duplicatedId) => duplicatedId.id === selfReferencingStandardId)).toBeUndefined();
  });
});
