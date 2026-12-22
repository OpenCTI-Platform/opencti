// TEMPORARY investigation test for filigran-private#258, not for commit.
import { appendFileSync } from 'node:fs';
const tmpLog = (...a: unknown[]) => appendFileSync('/Users/gabrielebonadiman/.claude/jobs/e76d1ef4/tmp/tmp258.log', a.map(String).join(' ') + '\n');
import { describe, it, expect } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { addCity } from '../../../src/domain/city';
import { addStixCoreRelationship } from '../../../src/domain/stixCoreRelationship';
import { deleteElementById } from '../../../src/database/middleware';
import { elRawCount, elLoadById } from '../../../src/database/engine';
import { READ_INDEX_DRAFT_OBJECTS } from '../../../src/database/utils';
import { ENTITY_TYPE_LOCATION_CITY } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { RELATION_RELATED_TO } from '../../../src/schema/stixCoreRelationship';
import type { AuthContext } from '../../../src/types/user';

const ITERATIONS = 20;

const countDraftCopies = (internalId: string, draftId: string) => elRawCount({
  index: READ_INDEX_DRAFT_OBJECTS,
  body: { query: { bool: { must: [{ term: { 'internal_id.keyword': internalId } }, { term: { 'draft_ids.keyword': draftId } }] } } },
});

const setup = async (tag: string) => {
  const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: `tmp-race-${tag}` });
  const a = await addCity(testContext, ADMIN_USER, { name: `tmp-race-a-${tag}` });
  const b = await addCity(testContext, ADMIN_USER, { name: `tmp-race-b-${tag}` });
  const rel = await addStixCoreRelationship(testContext, ADMIN_USER, { relationship_type: RELATION_RELATED_TO, fromId: a.id, toId: b.id });
  const draftContext: AuthContext = { ...testContext, draft_context: draft.id };
  return { draft, a, b, rel, draftContext };
};

const cleanup = async (s: Awaited<ReturnType<typeof setup>>) => {
  await deleteElementById(testContext, ADMIN_USER, s.draft.id, ENTITY_TYPE_DRAFT_WORKSPACE);
  await deleteElementById(testContext, ADMIN_USER, s.a.id, ENTITY_TYPE_LOCATION_CITY);
  await deleteElementById(testContext, ADMIN_USER, s.b.id, ENTITY_TYPE_LOCATION_CITY);
};

describe('TMP #258 draft delete race', () => {
  it('sequential deletes in a draft (control)', async () => {
    const counts: number[] = [];
    for (let i = 0; i < ITERATIONS; i += 1) {
      const s = await setup(`seq-${i}`);
      await deleteElementById(s.draftContext, ADMIN_USER, s.a.id, ENTITY_TYPE_LOCATION_CITY);
      await deleteElementById(s.draftContext, ADMIN_USER, s.b.id, ENTITY_TYPE_LOCATION_CITY);
      counts.push(await countDraftCopies(s.rel.id, s.draft.id));
      await cleanup(s);
    }
    tmpLog('TMP258 sequential relation draft copies per iteration:', JSON.stringify(counts));
    expect(counts.length).toBe(ITERATIONS);
  }, 600000);

  it('concurrent deletes in a draft sharing one relation', async () => {
    const counts: number[] = [];
    const errors: string[] = [];
    for (let i = 0; i < ITERATIONS; i += 1) {
      const s = await setup(`par-${i}`);
      const results = await Promise.allSettled([
        deleteElementById(s.draftContext, ADMIN_USER, s.a.id, ENTITY_TYPE_LOCATION_CITY),
        deleteElementById(s.draftContext, ADMIN_USER, s.b.id, ENTITY_TYPE_LOCATION_CITY),
      ]);
      results.filter((r) => r.status === 'rejected').forEach((r) => errors.push(String((r as PromiseRejectedResult).reason?.message)));
      const c = await countDraftCopies(s.rel.id, s.draft.id);
      counts.push(c);
      if (c > 1) {
        let loadError = 'none';
        try {
          await elLoadById(s.draftContext, ADMIN_USER, s.rel.id, { includeDeletedInDraft: true } as any);
        } catch (e: any) {
          loadError = e.message;
        }
        tmpLog(`TMP258 iteration ${i}: ${c} draft copies of ${s.rel.id}, elLoadById in draft -> ${loadError}`);
      }
      await cleanup(s);
    }
    tmpLog('TMP258 concurrent relation draft copies per iteration:', JSON.stringify(counts));
    tmpLog('TMP258 concurrent delete errors:', JSON.stringify(errors));
    expect(counts.length).toBe(ITERATIONS);
  }, 600000);
});
