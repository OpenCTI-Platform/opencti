import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { elDelete, elFindByIds, elIndex } from '../../../src/database/engine';
import { INDEX_STIX_DOMAIN_OBJECTS } from '../../../src/database/utils';
import { ENTITY_TYPE_ATTACK_PATTERN } from '../../../src/schema/stixDomainObject';
import { logApp } from '../../../src/config/conf';

describe('elFindByIds with an id shared by several documents', () => {
  // Indexed directly in ES to bypass the upsert/deduplication logic: the second document
  // carries the standard_id of the first one in its x_opencti_stix_ids.
  const baseDoc = {
    entity_type: ENTITY_TYPE_ATTACK_PATTERN,
    parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object', ENTITY_TYPE_ATTACK_PATTERN],
    base_type: 'ENTITY',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  const sharedId = `attack-pattern--${uuidv4()}`;
  const firstDoc = { ...baseDoc, internal_id: uuidv4(), standard_id: sharedId, name: 'Duplicated id first' };
  const secondDoc = {
    ...baseDoc,
    internal_id: uuidv4(),
    standard_id: `attack-pattern--${uuidv4()}`,
    x_opencti_stix_ids: [sharedId],
    name: 'Duplicated id second',
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    await elDelete(INDEX_STIX_DOMAIN_OBJECTS, firstDoc.internal_id).catch(() => {});
    await elDelete(INDEX_STIX_DOMAIN_OBJECTS, secondDoc.internal_id).catch(() => {});
  });

  it('should report the duplicated id when more documents than ids are returned', async () => {
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, firstDoc);
    await elIndex(INDEX_STIX_DOMAIN_OBJECTS, secondDoc);
    const infoSpy = vi.spyOn(logApp, 'info');

    const elements = await elFindByIds(testContext, ADMIN_USER, [sharedId]) as { internal_id: string }[];

    expect(elements.map((element) => element.internal_id).sort()).toEqual([firstDoc.internal_id, secondDoc.internal_id].sort());
    expect(infoSpy).toHaveBeenCalledWith(
      'Search query returned more elements than expected',
      { resultCount: 2, queryCount: 1, duplicatedIds: [sharedId] },
    );
  });
});
