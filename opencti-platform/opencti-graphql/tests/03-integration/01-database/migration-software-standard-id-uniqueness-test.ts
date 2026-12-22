import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { up } from '../../../src/migrations/1776859399668-software_case_insensitive_standard_id';
import { elDelete, elIndex, elLoadById } from '../../../src/database/engine';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { ES_INDEX_PREFIX } from '../../../src/database/utils';
import { ENTITY_SOFTWARE } from '../../../src/schema/stixCyberObservable';
import { generateStandardId } from '../../../src/schema/identifier';
import { type DuplicatedId, findDuplicatedIds } from '../../utils/idUniquenessHelper';

const INDEX_OBSERVABLES = `${ES_INDEX_PREFIX}_stix_cyber_observables`;

describe('Migration software_case_insensitive_standard_id id uniqueness on a single rewrite', () => {
  const baseDoc = { entity_type: ENTITY_SOFTWARE, parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Cyber-Observable', ENTITY_SOFTWARE], base_type: 'ENTITY', created_at: new Date().toISOString(), updated_at: new Date().toISOString() };
  const legacyName = `Uniqueness Software ${uuidv4()}`;
  const newId = generateStandardId(ENTITY_SOFTWARE, { name: legacyName });
  // Pre-migration Software whose lowercased id is already archived as a stix id on another Software.
  const legacySoftware = { ...baseDoc, internal_id: uuidv4(), name: legacyName, standard_id: `software--${uuidv4()}` };
  const holderName = `holder software ${uuidv4()}`;
  const stixIdHolder = { ...baseDoc, internal_id: uuidv4(), name: holderName, standard_id: generateStandardId(ENTITY_SOFTWARE, { name: holderName }), x_opencti_stix_ids: [newId] };
  const testInternalIds = [legacySoftware.internal_id, stixIdHolder.internal_id];
  let duplicatesAfterRun: DuplicatedId[] = [];
  beforeAll(async () => {
    await elIndex(INDEX_OBSERVABLES, legacySoftware);
    await elIndex(INDEX_OBSERVABLES, stixIdHolder);
    await new Promise<void>((resolve, reject) => {
      void up((error?: Error) => (error ? reject(error) : resolve()));
    });
    const duplicated = await findDuplicatedIds();
    duplicatesAfterRun = duplicated.filter((d) => d.copies.some((copy) => testInternalIds.includes(copy.internal_id)));
  });
  afterAll(async () => {
    await Promise.all(testInternalIds.map((id) => elDelete(INDEX_OBSERVABLES, id).catch(() => {})));
  });
  it('should not give a Software a standard_id already held by another document', () => {
    expect(duplicatesAfterRun).toEqual([]);
  });
  it('should load the migrated Software by its new standard_id', async () => {
    const loaded = await elLoadById(testContext, ADMIN_USER, newId);
    expect(loaded?.internal_id).toEqual(legacySoftware.internal_id);
  });
});
