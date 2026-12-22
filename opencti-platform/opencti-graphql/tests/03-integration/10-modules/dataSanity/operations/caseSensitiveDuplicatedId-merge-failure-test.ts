import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { migrateEntityType } from '../../../../../src/modules/dataSanity/operations/caseSensitiveDuplicatedId';
import { testContext } from '../../../../utils/testQuery';
import { elDelete, elIndex } from '../../../../../src/database/engine';
import { INDEX_STIX_DOMAIN_OBJECTS } from '../../../../../src/database/utils';
import { ENTITY_TYPE_ATTACK_PATTERN } from '../../../../../src/schema/stixDomainObject';
import { generateStandardId } from '../../../../../src/schema/identifier';
import { type DuplicatedId, findDuplicatedIds } from '../../../../utils/idUniquenessHelper';

vi.mock('../../../../../src/database/middleware', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../../src/database/middleware')>();
  return { ...original, mergeEntities: vi.fn().mockRejectedValue(new Error('Simulated merge failure')) };
});

describe('Operation caseSensitiveDuplicatedId when the merge fails', () => {
  const baseDoc = {
    entity_type: ENTITY_TYPE_ATTACK_PATTERN,
    parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object', ENTITY_TYPE_ATTACK_PATTERN],
    base_type: 'ENTITY',
    updated_at: new Date().toISOString(),
  };
  const newId = generateStandardId(ENTITY_TYPE_ATTACK_PATTERN, { x_mitre_id: 'T9996' });
  const legacyEntity = { ...baseDoc, internal_id: uuidv4(), standard_id: `attack-pattern--${uuidv4()}`, name: 'Legacy upper', x_mitre_id: 'T9996', created_at: '2020-01-01T00:00:00.000Z' };
  const recentEntity = { ...baseDoc, internal_id: uuidv4(), standard_id: newId, name: 'Recent lower', x_mitre_id: 't9996', created_at: '2025-01-01T00:00:00.000Z' };
  const testInternalIds = [legacyEntity.internal_id, recentEntity.internal_id];
  let duplicatesAfterRun: DuplicatedId[] = [];

  beforeAll(async () => {
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, legacyEntity);
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, recentEntity);
    await migrateEntityType(testContext, ENTITY_TYPE_ATTACK_PATTERN);
    const duplicated = await findDuplicatedIds();
    duplicatesAfterRun = duplicated.filter((duplicatedId) => duplicatedId.copies.some((copy) => testInternalIds.includes(copy.internal_id)));
  });

  afterAll(async () => {
    await Promise.all(testInternalIds.map((id) => elDelete(INDEX_STIX_DOMAIN_OBJECTS, id).catch(() => {})));
  });

  it('should not leave two documents sharing the new standard_id', () => {
    expect(duplicatesAfterRun).toEqual([]);
  });
});
