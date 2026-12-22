import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { up } from '../../../src/migrations/1776164753048-note_standard_id_abstract';
import { elDelete, elIndex, elLoadById } from '../../../src/database/engine';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { INDEX_STIX_DOMAIN_OBJECTS } from '../../../src/database/utils';
import { ENTITY_TYPE_CONTAINER_NOTE } from '../../../src/schema/stixDomainObject';
import { generateStandardId } from '../../../src/schema/identifier';
import { type DuplicatedId, findDuplicatedIds } from '../../utils/idUniquenessHelper';

describe('Migration note_standard_id_abstract id uniqueness', () => {
  const baseDoc = {
    entity_type: ENTITY_TYPE_CONTAINER_NOTE,
    parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object', 'Container', ENTITY_TYPE_CONTAINER_NOTE],
    base_type: 'ENTITY',
    created: '2024-01-01T00:00:00.000Z',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  const noteFields = { content: `Uniqueness note ${uuidv4()}`, created: baseDoc.created, attribute_abstract: 'Abstract' };
  const newId = generateStandardId(ENTITY_TYPE_CONTAINER_NOTE, noteFields);
  // Pre-migration Note whose recomputed id is already stored as a stix id on another Note.
  const legacyNote = { ...baseDoc, ...noteFields, internal_id: uuidv4(), standard_id: `note--${uuidv4()}` };
  const stixIdHolder = { ...baseDoc, internal_id: uuidv4(), content: `Holder ${uuidv4()}`, standard_id: `note--${uuidv4()}`, x_opencti_stix_ids: [newId] };
  const holderCurrentId = generateStandardId(ENTITY_TYPE_CONTAINER_NOTE, stixIdHolder);
  const testInternalIds = [legacyNote.internal_id, stixIdHolder.internal_id];
  let duplicatesAfterRun: DuplicatedId[] = [];

  beforeAll(async () => {
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, legacyNote);
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, { ...stixIdHolder, standard_id: holderCurrentId });
    await new Promise<void>((resolve, reject) => {
      void up((error?: Error) => (error ? reject(error) : resolve()));
    });
    const duplicated = await findDuplicatedIds();
    duplicatesAfterRun = duplicated.filter((duplicatedId) => duplicatedId.copies.some((copy) => testInternalIds.includes(copy.internal_id)));
  });

  afterAll(async () => {
    await Promise.all(testInternalIds.map((id) => elDelete(INDEX_STIX_DOMAIN_OBJECTS, id).catch(() => {})));
  });

  it('should not give a Note a standard_id already held by another document', () => {
    expect(duplicatesAfterRun).toEqual([]);
  });

  it('should load the migrated Note by its new standard_id', async () => {
    const loaded = await elLoadById(testContext, ADMIN_USER, newId);
    expect(loaded?.internal_id).toEqual(legacyNote.internal_id);
  });
});
