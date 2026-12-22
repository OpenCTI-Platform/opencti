import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { up } from '../../../src/migrations/1776859399668-software_case_insensitive_standard_id';
import { elDelete, elIndex, elLoadById } from '../../../src/database/engine';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { ES_INDEX_PREFIX } from '../../../src/database/utils';
import { ENTITY_SOFTWARE } from '../../../src/schema/stixCyberObservable';
import { generateStandardId } from '../../../src/schema/identifier';
import { type DuplicatedId, findDuplicatedIds } from '../../utils/idUniquenessHelper';

vi.mock('../../../src/database/middleware', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/database/middleware')>();
  return { ...original, mergeEntities: vi.fn().mockRejectedValue(new Error('Simulated merge failure')) };
});

const INDEX_OBSERVABLES = `${ES_INDEX_PREFIX}_stix_cyber_observables`;

describe('Migration software_case_insensitive_standard_id id uniqueness when the merge fails', () => {
  const baseDoc = { entity_type: ENTITY_SOFTWARE, parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Cyber-Observable', ENTITY_SOFTWARE], base_type: 'ENTITY', updated_at: new Date().toISOString() };
  const suffix = uuidv4();
  const newId = generateStandardId(ENTITY_SOFTWARE, { name: `merge software ${suffix}` });
  // Oldest entity is the merge target and gets patched to the id the lowercase sibling already holds.
  const legacyUpper = { ...baseDoc, internal_id: uuidv4(), name: `Merge Software ${suffix}`, standard_id: `software--${uuidv4()}`, created_at: '2020-01-01T00:00:00.000Z' };
  const recentLower = { ...baseDoc, internal_id: uuidv4(), name: `merge software ${suffix}`, standard_id: newId, created_at: '2025-01-01T00:00:00.000Z' };
  const testInternalIds = [legacyUpper.internal_id, recentLower.internal_id];
  let duplicatesAfterRun: DuplicatedId[] = [];
  beforeAll(async () => {
    await elIndex(INDEX_OBSERVABLES, legacyUpper);
    await elIndex(INDEX_OBSERVABLES, recentLower);
    await new Promise<void>((resolve, reject) => {
      void up((error?: Error) => (error ? reject(error) : resolve()));
    });
    const duplicated = await findDuplicatedIds();
    duplicatesAfterRun = duplicated.filter((d) => d.copies.some((copy) => testInternalIds.includes(copy.internal_id)));
  });
  afterAll(async () => {
    await Promise.all(testInternalIds.map((id) => elDelete(INDEX_OBSERVABLES, id).catch(() => {})));
  });
  it('should not leave two Software with the same standard_id', () => {
    expect(duplicatesAfterRun).toEqual([]);
  });
  it('should load the Software by its new standard_id', async () => {
    await expect(elLoadById(testContext, ADMIN_USER, newId)).resolves.toBeDefined();
  });
});
