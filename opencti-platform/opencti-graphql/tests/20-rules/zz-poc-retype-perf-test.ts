// PoC opencti#3571 (cross-type merge). Throwaway performance measurements.
import { appendFileSync } from 'node:fs';
import { describe, it } from 'vitest';
import { Promise as BluePromise } from 'bluebird';
import { testContext } from '../utils/testQuery';
import { SYSTEM_USER } from '../../src/utils/access';
import { createEntity, createRelation, mergeEntities } from '../../src/database/middleware';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL } from '../../src/schema/stixDomainObject';
import { RELATION_AUTHORED_BY, RELATION_USES } from '../../src/schema/stixCoreRelationship';
import { pocRetypeEntity } from '../../src/database/poc-retype';
import * as R from 'ramda';
import { buildEntityData, buildRelationData } from '../../src/database/data-builder';
import { elIndexElements, elRefreshIndices } from '../../src/database/engine';
import { READ_DATA_INDICES } from '../../src/database/utils';

const OUT = process.env.POC_OUT ?? '/tmp/poc-retype-perf.txt';
const N = Number(process.env.POC_N ?? 2000);
const CASES = (process.env.POC_CASES ?? 'merge,retype10,retype50').split(',');
const CONCURRENCY = Number(process.env.POC_CONCURRENCY ?? 20);
const SILENT = { publishStreamEvent: false };
const log = (...args: unknown[]) => appendFileSync(OUT, `${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}\n`);

// One Malware with n relations, each to its own Intrusion Set. invalidRatio of them are "Malware authored-by Intrusion Set",
// which a Tool doesn't allow; the others are "Intrusion Set uses Malware", which a Tool allows.
const buildDataset = async (label: string, n: number, invalidRatio: number) => {
  const suffix = Date.now();
  const malware = await createEntity(testContext, SYSTEM_USER, { name: `PocPerf-${label}-${suffix}` }, ENTITY_TYPE_MALWARE);
  const invalidCount = Math.round(n * invalidRatio);
  const start = Date.now();
  await BluePromise.map(Array.from({ length: n }, (_, i) => i), async (i) => {
    const intrusionSet = await createEntity(testContext, SYSTEM_USER, { name: `PocPerfIS-${label}-${suffix}-${i}` }, ENTITY_TYPE_INTRUSION_SET, SILENT);
    if (i < invalidCount) {
      await createRelation(testContext, SYSTEM_USER, { fromId: malware.internal_id, toId: intrusionSet.internal_id, relationship_type: RELATION_AUTHORED_BY }, SILENT);
    } else {
      await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.internal_id, toId: malware.internal_id, relationship_type: RELATION_USES }, SILENT);
    }
  }, { concurrency: CONCURRENCY });
  log(`  dataset ${label}: ${n} relations (${invalidCount} invalid for Tool) built in ${((Date.now() - start) / 1000).toFixed(1)}s`);
  return malware;
};

// Same dataset, injected in bulk: entities and relations are built in memory as the platform does, then indexed by batches.
// Denormalized ids are written by elIndexElements, as on a normal creation. No stream event, no history.
const BATCH = 1000;
const buildDatasetFast = async (label: string, n: number, invalidRatio: number) => {
  const suffix = Date.now();
  const malware = await createEntity(testContext, SYSTEM_USER, { name: `PocPerf-${label}-${suffix}` }, ENTITY_TYPE_MALWARE) as any;
  const invalidCount = Math.round(n * invalidRatio);
  const start = Date.now();
  for (const chunk of R.splitEvery(BATCH, Array.from({ length: n }, (_, i) => i))) {
    const entities = await Promise.all(chunk.map(async (i) => {
      const { element } = await buildEntityData(testContext, SYSTEM_USER, { name: `PocPerfIS-${label}-${suffix}-${i}`, confidence: 100, entity_type: ENTITY_TYPE_INTRUSION_SET }, ENTITY_TYPE_INTRUSION_SET) as any;
      return { i, element };
    }));
    await elIndexElements(testContext, SYSTEM_USER, ENTITY_TYPE_INTRUSION_SET, entities.map((e) => e.element), { refresh: false });
    const relations = await Promise.all(entities.map(async ({ i, element }) => {
      const input = i < invalidCount
        ? { relationship_type: RELATION_AUTHORED_BY, from: malware, to: element, fromId: malware.internal_id, toId: element.internal_id }
        : { relationship_type: RELATION_USES, from: element, to: malware, fromId: element.internal_id, toId: malware.internal_id };
      const { element: rel } = await buildRelationData(testContext, SYSTEM_USER, input) as any;
      return rel;
    }));
    await elIndexElements(testContext, SYSTEM_USER, 'stix-core-relationship', relations, { refresh: false });
  }
  await elRefreshIndices(READ_DATA_INDICES);
  log(`  dataset ${label} (bulk): ${n} relations (${invalidCount} invalid for Tool) built in ${((Date.now() - start) / 1000).toFixed(1)}s`);
  return malware;
};
const FAST = process.env.POC_FAST_DATASET === 'true';
const dataset = (label: string, n: number, ratio: number) => (FAST ? buildDatasetFast(label, n, ratio) : buildDataset(label, n, ratio));

describe('PoC retype: performance', () => {
  it('measures today\'s merge and a change of type', async () => {
    log(`\n=== Performance N=${N} concurrency=${CONCURRENCY} ${new Date().toISOString()} ===`);
    if (CASES.includes('merge')) {
      const source = await dataset('merge', N, 0);
      const target = await createEntity(testContext, SYSTEM_USER, { name: `PocPerfTarget-${Date.now()}` }, ENTITY_TYPE_MALWARE);
      const start = Date.now();
      await mergeEntities(testContext, SYSTEM_USER, target.internal_id, [source.internal_id]);
      log(`  baseline: today's same-type merge of ${N} relations: ${((Date.now() - start) / 1000).toFixed(1)}s`);
    }
    for (const [name, ratio] of [['retype10', 0.1], ['retype50', 0.5]] as const) {
      if (!CASES.includes(name)) continue;
      const malware = await dataset(name, N, ratio);
      const start = Date.now();
      const result = await pocRetypeEntity(testContext, SYSTEM_USER, malware.internal_id, ENTITY_TYPE_TOOL);
      log(`  ${name} (${process.env.POC_CONVERSION ?? 'middleware'}): change of type in ${((Date.now() - start) / 1000).toFixed(1)}s`, {
        connectionsUpdated: result.connectionsUpdated, scanned: result.relationsScanned, converted: result.relationsConverted, timings: result.timings,
      });
      // Check of the denormalized ids on both ends, read from the raw documents
      const { elRawGet, elRawCount } = await import('../../src/database/engine');
      const { READ_DATA_INDICES } = await import('../../src/database/utils');
      const raw = await elRawGet({ id: malware.internal_id, index: (malware as any)._index }) as any;
      const src = raw._source ?? {};
      const countOthers = (key: string) => elRawCount({ index: READ_DATA_INDICES, body: { query: { term: { [`${key}.keyword`]: malware.internal_id } } } });
      log('    denormalized ids', {
        entity: { authoredBy: (src['rel_authored-by.internal_id'] ?? []).length, relatedTo: (src['rel_related-to.internal_id'] ?? []).length, uses: (src['rel_uses.internal_id'] ?? []).length },
        otherEnds: { authoredBy: await countOthers('rel_authored-by.internal_id'), relatedTo: await countOthers('rel_related-to.internal_id'), uses: await countOthers('rel_uses.internal_id') },
      });
    }
  });
});
