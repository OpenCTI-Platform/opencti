import { afterEach, describe, expect, it } from 'vitest';
import { cleanEntityForIdsCollision, createEntity, deleteElementById } from '../../../src/database/middleware';
import { elRefreshIndices } from '../../../src/database/engine';
import { ES_INDEX_PREFIX } from '../../../src/database/utils';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';

// task 0050 lead 59: an entity whose aliases match two existing entities (one by its name, the other by its
// aliases), none with the input standard id, no update flag, fails with "This update will produce a duplicate"
// (mix600k-mid run, MITRE "WarzoneRAT" arriving after a "WARZONE" and a renamed "win.ave_maria"). Names are
// masked: BY_NAME stands for WARZONE, BY_ALIAS for win.ave_maria, the input for the MITRE malware.
describe('Upsert of an entity whose aliases match two existing entities (task 0050 lead 59)', () => {
  const created: string[] = [];

  afterEach(async () => {
    for (const id of created.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ENTITY_TYPE_MALWARE).catch(() => {});
    }
    created.length = 0;
  });

  const createMalware = async (input: Record<string, unknown>) => {
    const malware = await createEntity(testContext, ADMIN_USER, input, ENTITY_TYPE_MALWARE);
    created.push(malware.internal_id);
    return malware;
  };
  const byName = () => ({ name: 'WZCOLLISION', x_opencti_stix_ids: ['malware--8ff0f08c-2599-5eb2-be55-e5c60e0eb01f'] });
  const byAlias = () => ({ name: 'wz-collision.rat', aliases: ['WZCOLLISION RAT', 'WZCOLLISION AVE'] });
  const incoming = () => ({
    name: 'WZCOLLISION RAT',
    aliases: ['WZCOLLISION RAT', 'WZCOLLISION', 'WZCOLLISION AVE'],
    stix_id: 'malware--fde19a18-e502-467f-be14-58c71b4e7f4b',
  });

  const upsertOutcome = async () => {
    const outcome = await createEntity(testContext, ADMIN_USER, incoming(), ENTITY_TYPE_MALWARE)
      .then((entity) => ({ entity, error: undefined }))
      .catch((error) => ({ entity: undefined, error }));
    await elRefreshIndices([`${ES_INDEX_PREFIX}*`]);
    if (outcome.entity) created.push(outcome.entity.internal_id);
    return outcome;
  };

  it('should not fail with a duplicate when the name-matched entity was created first', async () => {
    const named = await createMalware(byName());
    await createMalware(byAlias());
    const { entity, error } = await upsertOutcome();
    expect(error?.message, 'upsert error').toBeUndefined();
    // the entities stay apart (no update flag): the input lands on the first one, under the name it already has
    expect(entity?.internal_id).toEqual(named.internal_id);
    expect(entity?.name).toEqual(named.name);
    expect(entity?.x_opencti_stix_ids).toContain(incoming().stix_id);
  });

  it('should not fail with a duplicate when the alias-matched entity was created first', async () => {
    await createMalware(byAlias());
    await createMalware(byName());
    const { entity, error } = await upsertOutcome();
    expect(error?.message, 'upsert error').toBeUndefined();
    expect(entity?.x_opencti_stix_ids).toContain(incoming().stix_id);
  });

  // The input cleaned for its target among the entities found: the name is the target's only when another found entity
  // owns it, by its name or an alias
  it('should keep the input name unless another found entity owns it', () => {
    const target = { internal_id: 't', name: 'TARGET', aliases: ['TARGET ALIAS'], standard_id: 'malware--t' };
    const other = { internal_id: 'o', name: 'OTHER', aliases: ['OTHER ALIAS'], standard_id: 'malware--o' };
    const clean = (name: string) => cleanEntityForIdsCollision({ name, aliases: [] }, ENTITY_TYPE_MALWARE, target, [target, other]).name;
    expect(clean('OTHER')).toEqual('TARGET');
    expect(clean('other alias')).toEqual('TARGET');
    expect(clean('NEW NAME')).toEqual('NEW NAME');
    // the target's own name or alias is not taken by another
    expect(clean('TARGET ALIAS')).toEqual('TARGET ALIAS');
    expect(cleanEntityForIdsCollision({ aliases: [] }, ENTITY_TYPE_MALWARE, target, [target, other]).name).toBeUndefined();
  });
});
