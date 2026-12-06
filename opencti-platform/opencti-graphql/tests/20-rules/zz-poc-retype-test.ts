// PoC opencti#3571 (cross-type merge). Throwaway test: it records observations, it does not guard behaviour.
import { appendFileSync } from 'node:fs';
import { describe, it } from 'vitest';
import { testContext } from '../utils/testQuery';
import { SYSTEM_USER } from '../../src/utils/access';
import { createEntity, createRelation } from '../../src/database/middleware';
import { fullRelationsList, storeLoadById } from '../../src/database/middleware-loader';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL } from '../../src/schema/stixDomainObject';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../src/schema/general';
import { RELATION_AUTHORED_BY, RELATION_USES } from '../../src/schema/stixCoreRelationship';
import { checkStixCoreRelationshipMapping } from '../../src/database/stix';
import { pocRetypeEntity } from '../../src/database/poc-retype';
import { pocRedirect } from '../../src/database/poc-redirect-config';
import { internalFindByIds } from '../../src/database/middleware-loader';
import { generateStandardId } from '../../src/schema/identifier';

const OUT = process.env.POC_OUT ?? '/tmp/poc-retype.txt';
const log = (...args: unknown[]) => appendFileSync(OUT, `${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}\n`);

const attempt = async (label: string, fn: () => Promise<unknown>) => {
  try {
    const result = await fn();
    log(`  [${label}] OK`, result);
  } catch (err: any) {
    log(`  [${label}] ERROR`, err?.message ?? String(err));
  }
};

const scenario = async (title: string) => {
  const suffix = Date.now();
  const malwareName = `PocMimikatz-${suffix}`;
  const aliasName = `PocMimiAlias-${suffix}`;
  const feedStixId = `malware--${crypto.randomUUID()}`;
  log(`\n=== ${title} (redirect hook ${pocRedirect.enabled ? 'ON' : 'OFF'}) ${new Date().toISOString()} ===`);
  log('mapping Malware authored-by Intrusion-Set:', checkStixCoreRelationshipMapping(ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET, RELATION_AUTHORED_BY));
  log('mapping Tool authored-by Intrusion-Set:', checkStixCoreRelationshipMapping(ENTITY_TYPE_TOOL, ENTITY_TYPE_INTRUSION_SET, RELATION_AUTHORED_BY));

  const intrusionSet = await createEntity(testContext, SYSTEM_USER, { name: `PocIS-${suffix}` }, ENTITY_TYPE_INTRUSION_SET);
  const malware = await createEntity(testContext, SYSTEM_USER, {
    name: malwareName, aliases: [aliasName], stix_id: feedStixId, is_family: true, malware_types: ['trojan'],
  }, ENTITY_TYPE_MALWARE);
  log('malware created', { id: malware.internal_id, standard_id: malware.standard_id, stix_ids: malware.x_opencti_stix_ids, i_aliases_ids: malware.i_aliases_ids });
  await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.internal_id, toId: malware.internal_id, relationship_type: RELATION_USES });
  await createRelation(testContext, SYSTEM_USER, { fromId: malware.internal_id, toId: intrusionSet.internal_id, relationship_type: RELATION_AUTHORED_BY });

  const result = await pocRetypeEntity(testContext, SYSTEM_USER, malware.internal_id, ENTITY_TYPE_TOOL);
  log('retype result', result);

  const reloaded = await storeLoadById(testContext, SYSTEM_USER, malware.internal_id, ABSTRACT_STIX_CORE_OBJECT) as any;
  log('reloaded', { entity_type: reloaded.entity_type, standard_id: reloaded.standard_id, stix_ids: reloaded.x_opencti_stix_ids, i_aliases_ids: reloaded.i_aliases_ids, is_family: reloaded.is_family, malware_types: reloaded.malware_types });
  const relations = await fullRelationsList(testContext, SYSTEM_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: malware.internal_id }) as any[];
  log('relations after retype', relations.map((r) => `${r.fromType} ${r.relationship_type} ${r.toType}`));

  log('-- later imports --');
  // Relations first: resolving an endpoint is not typed.
  await attempt('relation uses -> old malware standard_id', async () => {
    const rel = await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.standard_id, toId: malware.standard_id, relationship_type: RELATION_USES }) as any;
    return { toId: rel.toId, toType: rel.toType, sameEntity: rel.toId === malware.internal_id };
  });
  await attempt('relation uses -> feed stix_id', async () => {
    const rel = await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.standard_id, toId: feedStixId, relationship_type: RELATION_USES }) as any;
    return { toId: rel.toId, toType: rel.toType, sameEntity: rel.toId === malware.internal_id };
  });
  await attempt('relation authored-by from old malware standard_id', async () => {
    const rel = await createRelation(testContext, SYSTEM_USER, { fromId: malware.standard_id, toId: intrusionSet.standard_id, relationship_type: RELATION_AUTHORED_BY }) as any;
    return { fromId: rel.fromId, fromType: rel.fromType };
  });
  // Entity re-import by alias only (different name), then by name.
  await attempt('entity Malware by alias name', async () => {
    const e = await createEntity(testContext, SYSTEM_USER, { name: aliasName }, ENTITY_TYPE_MALWARE) as any;
    return { id: e.internal_id, entity_type: e.entity_type, sameEntity: e.internal_id === malware.internal_id };
  });
  await attempt('entity Malware by name', async () => {
    const e = await createEntity(testContext, SYSTEM_USER, { name: malwareName }, ENTITY_TYPE_MALWARE) as any;
    return { id: e.internal_id, entity_type: e.entity_type, sameEntity: e.internal_id === malware.internal_id };
  });
  await attempt('relation uses -> old malware standard_id (after re-import)', async () => {
    const rel = await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.standard_id, toId: malware.standard_id, relationship_type: RELATION_USES }) as any;
    return { toId: rel.toId, toType: rel.toType, sameEntity: rel.toId === malware.internal_id };
  });
  log('redirect counters', { hits: pocRedirect.hits, relationAdaptations: pocRedirect.relationAdaptations });
};

describe('PoC retype: behaviour of later imports', () => {
  it('without redirect hook (today)', async () => {
    pocRedirect.enabled = false;
    await scenario('Redirect baseline');
  });
  it('with redirect hook (group lookup)', async () => {
    pocRedirect.enabled = true;
    pocRedirect.hits = 0;
    pocRedirect.relationAdaptations = 0;
    try {
      await scenario('Redirect prototype');
    } finally {
      pocRedirect.enabled = false;
    }
  });
  it('cost of the group lookup on the normal path (no match)', async () => {
    const runs = 300;
    const measure = async (types: string | string[]) => {
      const start = performance.now();
      for (let i = 0; i < runs; i += 1) {
        const name = `PocMissing-${crypto.randomUUID()}`;
        const ids = [generateStandardId(ENTITY_TYPE_MALWARE, { name }), `malware--${crypto.randomUUID()}`];
        await internalFindByIds(testContext, SYSTEM_USER, ids, { type: types });
      }
      return (performance.now() - start) / runs;
    };
    await measure(ENTITY_TYPE_MALWARE); // warm up
    const typed = await measure(ENTITY_TYPE_MALWARE);
    const group = await measure([ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL]);
    const typed2 = await measure(ENTITY_TYPE_MALWARE);
    const group2 = await measure([ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL]);
    log(`\n=== Normal path cost (${runs} lookups each, ms per lookup) ===`);
    log({ typed: typed.toFixed(2), group: group.toFixed(2), typed2: typed2.toFixed(2), group2: group2.toFixed(2) });
  });
});

describe('PoC retype: silent writes', () => {
  it('records the stream events published by each step', async () => {
    const { getClientBase } = await import('../../src/database/redis');
    const { LIVE_STREAM_NAME } = await import('../../src/database/stream/stream-utils');
    const client = getClientBase() as any;
    const lastId = async () => {
      const last = await client.xrevrange(LIVE_STREAM_NAME, '+', '-', 'COUNT', 1);
      return last.length > 0 ? last[0][0] : '0-0';
    };
    const eventsSince = async (from: string) => {
      const entries = await client.xrange(LIVE_STREAM_NAME, `(${from}`, '+');
      return entries.map(([, fields]: [string, string[]]) => {
        const map: Record<string, string> = {};
        for (let i = 0; i < fields.length; i += 2) map[fields[i]] = fields[i + 1];
        const data = map.data ? JSON.parse(map.data) : {};
        return `${map.type} ${data.type ?? ''} ${data.relationship_type ?? ''}`.trim();
      });
    };
    const suffix = Date.now();
    log(`\n=== Silent writes ${new Date().toISOString()} ===`);
    let marker = await lastId();
    const intrusionSet = await createEntity(testContext, SYSTEM_USER, { name: `PocSilentIS-${suffix}` }, ENTITY_TYPE_INTRUSION_SET);
    const malware = await createEntity(testContext, SYSTEM_USER, { name: `PocSilent-${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE);
    await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.internal_id, toId: malware.internal_id, relationship_type: RELATION_USES });
    await createRelation(testContext, SYSTEM_USER, { fromId: malware.internal_id, toId: intrusionSet.internal_id, relationship_type: RELATION_AUTHORED_BY });
    log('setup (published, for reference):', await eventsSince(marker));

    marker = await lastId();
    await pocRetypeEntity(testContext, SYSTEM_USER, malware.internal_id, ENTITY_TYPE_TOOL);
    log('retype (delete invalid, document, connections, recreate):', await eventsSince(marker));

    marker = await lastId();
    await createEntity(testContext, SYSTEM_USER, { name: `PocSilent-${suffix}`, description: 'silent upsert' }, ENTITY_TYPE_TOOL, { publishStreamEvent: false });
    log('entity upsert with publishStreamEvent false:', await eventsSince(marker));

    marker = await lastId();
    await createRelation(testContext, SYSTEM_USER, {
      fromId: intrusionSet.internal_id, toId: malware.internal_id, relationship_type: RELATION_USES, description: 'silent relation upsert',
    }, { publishStreamEvent: false });
    log('relation upsert with publishStreamEvent false:', await eventsSince(marker));

    marker = await lastId();
    await createEntity(testContext, SYSTEM_USER, { name: `PocSilent-${suffix}`, description: 'published upsert' }, ENTITY_TYPE_TOOL);
    log('entity upsert published (for reference):', await eventsSince(marker));
  });
});

describe('PoC retype: duplicates and stream event', () => {
  it('records relation dedup on re-import and the merge event of a pure change of type', async () => {
    const { buildMergeEvent } = await import('../../src/database/stream/stream-utils');
    const { storeLoadByIdWithRefs } = await import('../../src/database/middleware');
    const suffix = Date.now();
    log(`\n=== Dedup and stream event ${new Date().toISOString()} ===`);
    pocRedirect.enabled = true;
    try {
      const intrusionSet = await createEntity(testContext, SYSTEM_USER, { name: `PocDedupIS-${suffix}` }, ENTITY_TYPE_INTRUSION_SET);
      const malware = await createEntity(testContext, SYSTEM_USER, { name: `PocDedup-${suffix}` }, ENTITY_TYPE_MALWARE);
      const oldStandardId = malware.standard_id;
      const uses = await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.internal_id, toId: malware.internal_id, relationship_type: RELATION_USES }) as any;
      const dated = await createRelation(testContext, SYSTEM_USER, {
        fromId: intrusionSet.internal_id, toId: malware.internal_id, relationship_type: RELATION_USES,
        start_time: '2024-01-01T00:00:00.000Z', stop_time: '2024-06-01T00:00:00.000Z',
      }) as any;
      log('relations before', { uses: uses.standard_id, dated: dated.standard_id });
      const previous = await storeLoadByIdWithRefs(testContext, SYSTEM_USER, malware.internal_id) as any;
      await pocRetypeEntity(testContext, SYSTEM_USER, malware.internal_id, ENTITY_TYPE_TOOL);
      const current = await storeLoadByIdWithRefs(testContext, SYSTEM_USER, malware.internal_id) as any;
      // Re-import the same relations from a feed that still knows the Malware
      const again = await createRelation(testContext, SYSTEM_USER, { fromId: intrusionSet.standard_id, toId: oldStandardId, relationship_type: RELATION_USES }) as any;
      const againDated = await createRelation(testContext, SYSTEM_USER, {
        fromId: intrusionSet.standard_id, toId: oldStandardId, relationship_type: RELATION_USES,
        start_time: '2024-01-01T00:00:00.000Z', stop_time: '2024-06-01T00:00:00.000Z',
      }) as any;
      log('re-imported relations', { again: again.internal_id === uses.internal_id ? 'same as undated' : again.standard_id, againDated: againDated.internal_id === dated.internal_id ? 'same as dated' : againDated.standard_id });
      const all = await fullRelationsList(testContext, SYSTEM_USER, RELATION_USES, { fromOrToId: malware.internal_id }) as any[];
      log('uses relations on the entity after re-import:', all.length);
      // Pure change of type published as a merge of the previous identity into the new one
      const event = await buildMergeEvent(SYSTEM_USER, previous, current, [previous]);
      log('merge event for a pure change of type', {
        type: event.type, message: event.message, data: { id: event.data.id, type: event.data.type },
        sources: event.context.sources.map((s: any) => ({ id: s.id, type: s.type })),
        patch: event.context.patch.map((p: any) => `${p.op} ${p.path}`),
      });
    } finally {
      pocRedirect.enabled = false;
    }
  });
});
