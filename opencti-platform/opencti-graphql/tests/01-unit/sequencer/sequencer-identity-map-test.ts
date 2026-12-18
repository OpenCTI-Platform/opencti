import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SequencerIdentityMap } from '../../../src/database/sequencer/sequencer-identity-map';
import { SEQUENCER_CONFIG } from '../../../src/database/sequencer/sequencer-config';
import { executionContext } from '../../../src/utils/access';
import type { AuthUser } from '../../../src/types/user';

const bypassUser = {
  id: 'user1',
  internal_id: 'user1',
  capabilities: [{ name: 'BYPASS' }],
  origin: {},
} as unknown as AuthUser;

const element = (internalId: string, standardId: string, type = 'Malware', extra: Record<string, any> = {}) => ({
  internal_id: internalId,
  standard_id: standardId,
  entity_type: type,
  parent_types: ['Stix-Domain-Object', 'Stix-Core-Object'],
  ...extra,
});

const savedSize = SEQUENCER_CONFIG.identityMapSize;
const savedTtl = SEQUENCER_CONFIG.identityMapTtlS;
const savedMode = SEQUENCER_CONFIG.mode;

describe('sequencer identity map (plan 0009 C3/C5)', () => {
  beforeAll(() => {
    SEQUENCER_CONFIG.mode = 'batch';
    SEQUENCER_CONFIG.identityMapSize = 100;
    SEQUENCER_CONFIG.identityMapTtlS = 600;
  });
  afterAll(() => {
    SEQUENCER_CONFIG.mode = savedMode;
    SEQUENCER_CONFIG.identityMapSize = savedSize;
    SEQUENCER_CONFIG.identityMapTtlS = savedTtl;
  });

  it('serves an element by any of its instance ids', async () => {
    const map = new SequencerIdentityMap();
    map.ingestBare([element('int1', 'malware--aaa', 'Malware', { x_opencti_stix_ids: ['malware--bbb'] })]);
    const ctx = executionContext('test');
    const byStandard = await map.serveBare(ctx, bypassUser, ['malware--aaa'], {});
    const byStix = await map.serveBare(ctx, bypassUser, ['malware--bbb'], {});
    const byInternal = await map.serveBare(ctx, bypassUser, ['int1'], {});
    expect(byStandard?.hits.map((h) => h.internal_id)).toEqual(['int1']);
    expect(byStix?.hits.map((h) => h.internal_id)).toEqual(['int1']);
    expect(byInternal?.hits.map((h) => h.internal_id)).toEqual(['int1']);
    expect(byInternal?.misses).toEqual([]);
  });

  it('reports unknown ids as misses and filters by requested type', async () => {
    const map = new SequencerIdentityMap();
    map.ingestBare([element('int1', 'malware--aaa')]);
    const ctx = executionContext('test');
    const unknown = await map.serveBare(ctx, bypassUser, ['whatever--zzz'], {});
    expect(unknown?.hits).toEqual([]);
    expect(unknown?.misses).toEqual(['whatever--zzz']);
    const wrongType = await map.serveBare(ctx, bypassUser, ['malware--aaa'], { type: 'Indicator' });
    expect(wrongType?.misses).toEqual(['malware--aaa']);
    const parentType = await map.serveBare(ctx, bypassUser, ['malware--aaa'], { type: 'Stix-Domain-Object' });
    expect(parentType?.hits.length).toBe(1);
  });

  it('refuses ineligible opts and non-batch mode', async () => {
    const map = new SequencerIdentityMap();
    map.ingestBare([element('int1', 'malware--aaa')]);
    const ctx = executionContext('test');
    expect(await map.serveBare(ctx, bypassUser, ['malware--aaa'], { withoutRels: false })).toBeNull();
    expect(await map.serveBare(ctx, bypassUser, ['malware--aaa'], { relCount: true })).toBeNull();
    SEQUENCER_CONFIG.mode = 'passthrough';
    expect(await map.serveBare(ctx, bypassUser, ['malware--aaa'], {})).toBeNull();
    SEQUENCER_CONFIG.mode = 'batch';
  });

  it('eviction by any id removes the element and all its keys', async () => {
    const map = new SequencerIdentityMap();
    map.ingestBare([element('int1', 'malware--aaa', 'Malware', { x_opencti_stix_ids: ['malware--bbb'] })]);
    map.evict(['malware--bbb']);
    const ctx = executionContext('test');
    const after = await map.serveBare(ctx, bypassUser, ['int1', 'malware--aaa'], {});
    expect(after?.hits).toEqual([]);
    expect(after?.misses).toEqual(['int1', 'malware--aaa']);
    expect(map.size()).toBe(0);
  });

  it('bounds the size LRU-style', () => {
    SEQUENCER_CONFIG.identityMapSize = 3;
    const map = new SequencerIdentityMap();
    map.ingestBare([element('a', 's--a'), element('b', 's--b'), element('c', 's--c')]);
    expect(map.hasBare('s--a')).toBe(true); // touches a: b is now the oldest
    map.ingestBare([element('d', 's--d')]);
    expect(map.size()).toBe(3);
    expect(map.hasBare('s--b')).toBe(false);
    expect(map.hasBare('s--a')).toBe(true);
    SEQUENCER_CONFIG.identityMapSize = 100;
  });

  it('expires entries after the TTL', () => {
    SEQUENCER_CONFIG.identityMapTtlS = -1; // already expired on ingest
    const map = new SequencerIdentityMap();
    map.ingestBare([element('int1', 'malware--aaa')]);
    expect(map.hasBare('malware--aaa')).toBe(false);
    SEQUENCER_CONFIG.identityMapTtlS = 600;
  });

  it('serves the with-refs level only for entries loaded with refs', async () => {
    const map = new SequencerIdentityMap();
    const bare = element('int1', 'malware--aaa');
    map.ingestBare([bare]);
    const ctx = executionContext('test');
    const before = await map.serveWithRefs(ctx, bypassUser, ['malware--aaa'], {});
    expect(before?.misses).toEqual(['malware--aaa']);
    map.ingestWithRefs({ ...bare, objectMarking: [{ internal_id: 'm1' }] });
    const after = await map.serveWithRefs(ctx, bypassUser, ['malware--aaa'], {});
    expect(after?.hits.length).toBe(1);
    expect(after?.hits[0].objectMarking?.[0]?.internal_id).toBe('m1');
  });

  // s10.3 rung 1: per-batch negative cache
  it('serves known-absent ids as neither hit nor miss (no ES trip)', async () => {
    const map = new SequencerIdentityMap();
    map.markAbsent(['malware--gone'], null);
    const ctx = executionContext('test');
    const served = await map.serveBare(ctx, bypassUser, ['malware--gone'], { type: 'Malware' });
    expect(served?.hits).toEqual([]);
    expect(served?.misses).toEqual([]);
  });

  it('typed absence only answers queries narrower than the probe', async () => {
    const map = new SequencerIdentityMap();
    map.markAbsent(['ref--gone'], ['External-Reference', 'Label']);
    const ctx = executionContext('test');
    const subset = await map.serveBare(ctx, bypassUser, ['ref--gone'], { type: 'External-Reference' });
    expect(subset?.misses).toEqual([]);
    const outside = await map.serveBare(ctx, bypassUser, ['ref--gone'], { type: 'Tool' });
    expect(outside?.misses).toEqual(['ref--gone']);
    const untypedQuery = await map.serveBare(ctx, bypassUser, ['ref--gone'], {});
    expect(untypedQuery?.misses).toEqual(['ref--gone']);
  });

  it('presence always wins over absence, and ingest revokes it', async () => {
    const map = new SequencerIdentityMap();
    map.ingestBare([element('int1', 'malware--aaa')]);
    map.markAbsent(['malware--aaa'], null); // no-op: the element is present
    const ctx = executionContext('test');
    const served = await map.serveBare(ctx, bypassUser, ['malware--aaa'], {});
    expect(served?.hits.map((h) => h.internal_id)).toEqual(['int1']);
    // absent first, then created within the batch (apply result ingested)
    map.markAbsent(['malware--new'], null);
    expect(map.isKnownAbsent('malware--new', null)).toBe(true);
    map.ingestBare([element('int2', 'malware--new')]);
    expect(map.isKnownAbsent('malware--new', null)).toBe(false);
    const after = await map.serveBare(ctx, bypassUser, ['malware--new'], {});
    expect(after?.hits.map((h) => h.internal_id)).toEqual(['int2']);
  });

  it('clearAbsent restores the miss behavior at batch boundaries', async () => {
    const map = new SequencerIdentityMap();
    map.markAbsent(['malware--gone'], null);
    map.clearAbsent();
    const ctx = executionContext('test');
    const served = await map.serveBare(ctx, bypassUser, ['malware--gone'], {});
    expect(served?.misses).toEqual(['malware--gone']);
  });
});

// written index (2026-09-21): batch-local pin of the running batch's own writes
describe('sequencer identity map written index', () => {
  const savedWritten = SEQUENCER_CONFIG.writtenIndex;
  beforeAll(() => {
    SEQUENCER_CONFIG.mode = 'batch';
    SEQUENCER_CONFIG.identityMapSize = 100;
    SEQUENCER_CONFIG.identityMapTtlS = 600;
    SEQUENCER_CONFIG.writtenIndex = true;
  });
  afterAll(() => {
    SEQUENCER_CONFIG.mode = savedMode;
    SEQUENCER_CONFIG.identityMapSize = savedSize;
    SEQUENCER_CONFIG.identityMapTtlS = savedTtl;
    SEQUENCER_CONFIG.writtenIndex = savedWritten;
  });

  it('keeps an own write through an invalidation and a whole-map clear, until the commit evict', async () => {
    const map = new SequencerIdentityMap();
    map.ingestWritten(element('int1', 'malware--aaa', 'Malware', { x_opencti_stix_ids: ['malware--bbb'] }), false);
    const ctx = executionContext('test');
    map.evict(['malware--bbb']); // pub/sub EDIT or barrier invalidation mid-batch
    const served = await map.serveBare(ctx, bypassUser, ['malware--aaa'], {});
    expect(served?.hits.map((h) => h.internal_id)).toEqual(['int1']);
    map.clear(); // update-by-query barrier with an unknown scope
    expect(map.resolveInternalId('malware--bbb')).toBe('int1');
    expect(map.writtenSize()).toBe(1);
    map.evict(['int1'], 'write'); // the loop's commit-time evict
    expect(map.writtenSize()).toBe(0);
    expect(map.hasBare('malware--aaa')).toBe(false);
  });

  it('survives the LRU bound and is dropped by clearWritten', () => {
    SEQUENCER_CONFIG.identityMapSize = 2;
    const map = new SequencerIdentityMap();
    map.ingestWritten(element('w', 's--w'), false);
    map.ingestBare([element('a', 's--a'), element('b', 's--b'), element('c', 's--c')]);
    expect(map.size()).toBe(2);
    expect(map.hasBare('s--w')).toBe(true);
    map.clearWritten();
    expect(map.hasBare('s--w')).toBe(false);
    SEQUENCER_CONFIG.identityMapSize = 100;
  });

  it('a later write of the same element replaces the pinned entry', () => {
    const map = new SequencerIdentityMap();
    map.ingestWritten(element('int1', 'malware--aaa'), false);
    map.ingestWritten({ ...element('int1', 'malware--aaa'), name: 'v2' }, false);
    expect(map.peekBare('malware--aaa')?.name).toBe('v2');
    expect(map.writtenSize()).toBe(1);
  });

  it('with the knob off, an invalidation drops an own write as before', () => {
    SEQUENCER_CONFIG.writtenIndex = false;
    const map = new SequencerIdentityMap();
    map.ingestWritten(element('int1', 'malware--aaa'), false);
    map.evict(['malware--aaa']);
    expect(map.hasBare('malware--aaa')).toBe(false);
    expect(map.writtenSize()).toBe(0);
    SEQUENCER_CONFIG.writtenIndex = true;
  });
});

describe('sequencer identity map: creations of the running batch (2026-09-25)', () => {
  beforeAll(() => {
    SEQUENCER_CONFIG.mode = 'batch';
    SEQUENCER_CONFIG.identityMapSize = 100;
    SEQUENCER_CONFIG.identityMapTtlS = 600;
  });
  afterAll(() => {
    SEQUENCER_CONFIG.mode = savedMode;
    SEQUENCER_CONFIG.identityMapSize = savedSize;
    SEQUENCER_CONFIG.identityMapTtlS = savedTtl;
  });

  it('tells a creation of the batch from an upsert of a pre-existing element by created_at', () => {
    const map = new SequencerIdentityMap();
    const start = Date.parse('2026-09-25T10:00:00.000Z');
    map.beginBatch(start);
    map.ingestWritten(element('created', 'malware--new', 'Malware', { created_at: '2026-09-25T10:00:01.000Z' }), false);
    map.ingestWritten(element('upserted', 'malware--old', 'Malware', { created_at: '2026-09-01T00:00:00.000Z' }), true);
    map.ingestWritten(element('undated', 'malware--nodate'), false);
    expect(map.wasCreatedInBatch('created')).toBe(true);
    expect(map.wasCreatedInBatch('upserted')).toBe(false);
    expect(map.wasCreatedInBatch('undated')).toBe(false);
    map.clearWritten();
    expect(map.wasCreatedInBatch('created')).toBe(false);
  });

  it('marks an element written in the batch only when its apply buffered writes, a no-op one staying readable (task 0050)', () => {
    const map = new SequencerIdentityMap();
    map.beginBatch(Date.now());
    map.ingestWritten(element('noop', 'malware--noop'), true, undefined, false);
    map.ingestWritten(element('wrote', 'malware--wrote'), true);
    expect(map.wasWrittenInBatch('noop')).toBe(false);
    expect(map.wasWrittenInBatch('wrote')).toBe(true);
    // a later no-op never clears an earlier write
    map.ingestWritten(element('wrote', 'malware--wrote'), true, undefined, false);
    expect(map.wasWrittenInBatch('wrote')).toBe(true);
    map.clearWritten();
    expect(map.wasWrittenInBatch('wrote')).toBe(false);
  });

  it('marks an element an apply wrote besides its result as written in the batch, its with-refs copy no longer a basis (task 0050)', () => {
    const map = new SequencerIdentityMap();
    map.ingestWithRefs(element('nested', 'malware--nested'));
    map.markWrittenInBatch('nested');
    expect(map.wasWrittenInBatch('nested'), 'outside a batch').toBe(false);
    expect(map.hasWithRefs('nested')).toBe(true);
    map.beginBatch(Date.now());
    map.markWrittenInBatch('nested');
    map.markWrittenInBatch('unknown');
    expect(map.wasWrittenInBatch('nested')).toBe(true);
    expect(map.hasWithRefs('nested')).toBe(false);
    expect(map.resolveInternalId('malware--nested'), 'still known').toEqual('nested');
    expect(map.wasWrittenInBatch('unknown')).toBe(true);
  });

  it('reports an element whose id was marked absent by the pre-resolution, and no other', () => {
    const map = new SequencerIdentityMap();
    map.beginBatch(Date.now());
    map.markAbsent(['ipv4-addr--absent'], null);
    expect(map.wasAbsentAtBatchStart(element('int1', 'ipv4-addr--absent', 'IPv4-Addr'))).toBe(true);
    expect(map.wasAbsentAtBatchStart(element('int2', 'ipv4-addr--other', 'IPv4-Addr', { x_opencti_stix_ids: ['ipv4-addr--absent'] }))).toBe(true);
    expect(map.wasAbsentAtBatchStart(element('int3', 'ipv4-addr--present', 'IPv4-Addr'))).toBe(false);
    map.clearAbsent();
    expect(map.wasAbsentAtBatchStart(element('int1', 'ipv4-addr--absent', 'IPv4-Addr'))).toBe(false);
  });
});
