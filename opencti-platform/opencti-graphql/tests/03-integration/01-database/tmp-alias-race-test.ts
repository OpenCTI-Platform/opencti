// TEMPORARY investigation test for filigran-private#258, not for commit.
import { appendFileSync } from 'node:fs';
const tmpLog = (...a: unknown[]) => appendFileSync('/Users/gabrielebonadiman/.claude/jobs/e76d1ef4/tmp/tmp258-alias.log', a.map(String).join(' ') + '\n');
import { describe, it, expect } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addCity } from '../../../src/domain/city';
import { deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { elLoadById } from '../../../src/database/engine';
import { ENTITY_TYPE_LOCATION_CITY } from '../../../src/schema/stixDomainObject';

const ITERATIONS = 20;

const run = async (tag: string, concurrent: boolean) => {
  const a = await addCity(testContext, ADMIN_USER, { name: `tmp-alias-a-${tag}` });
  const aliasName = `tmp-alias-x-${tag}`;
  const doUpdate = () => updateAttribute(testContext, ADMIN_USER, a.id, ENTITY_TYPE_LOCATION_CITY, [{ key: 'x_opencti_aliases', value: [aliasName] }]);
  const doCreate = () => addCity(testContext, ADMIN_USER, { name: aliasName });
  let created: any;
  const errors: string[] = [];
  if (concurrent) {
    const r = await Promise.allSettled([doUpdate(), doCreate()]);
    r.forEach((x) => { if (x.status === 'rejected') errors.push(String(x.reason?.message)); });
    created = r[1].status === 'fulfilled' ? r[1].value : undefined;
  } else {
    await doUpdate();
    created = await doCreate();
  }
  let loadResult = 'single';
  if (created) {
    try {
      await elLoadById(testContext, ADMIN_USER, created.standard_id);
    } catch (e: any) {
      loadResult = e.message;
    }
  }
  const twoEntities = created && created.id !== a.id;
  await deleteElementById(testContext, ADMIN_USER, a.id, ENTITY_TYPE_LOCATION_CITY);
  if (twoEntities) await deleteElementById(testContext, ADMIN_USER, created.id, ENTITY_TYPE_LOCATION_CITY);
  return { twoEntities, loadResult, errors };
};

describe('TMP #258 alias vs name race', () => {
  it('sequential (control)', async () => {
    const out = [];
    for (let i = 0; i < ITERATIONS; i += 1) out.push(await run(`seq-${i}`, false));
    tmpLog('SEQ', JSON.stringify(out));
    expect(out.length).toBe(ITERATIONS);
  }, 600000);
  it('concurrent alias update and creation', async () => {
    const out = [];
    for (let i = 0; i < ITERATIONS; i += 1) out.push(await run(`par-${i}`, true));
    tmpLog('PAR', JSON.stringify(out));
    expect(out.length).toBe(ITERATIONS);
  }, 600000);
});
