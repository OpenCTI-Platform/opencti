import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as redis from '../../../src/database/redis';
import * as loader from '../../../src/database/middleware-loader';
import { buildEnrichmentCompletion, trackWorkTouchedElement } from '../../../src/database/work-touched-elements';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { testContext } from '../../utils/testQuery';
import { logApp } from '../../../src/config/conf';
import { SYSTEM_USER } from '../../../src/utils/access';
import { ENTITY_TYPE_WORKSPACE } from '../../../src/modules/workspace/workspace-types';
import { ABSTRACT_STIX_OBJECT, ABSTRACT_STIX_RELATIONSHIP } from '../../../src/schema/general';

vi.mock('../../../src/database/redis', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, redisAddWorkTouchedElements: vi.fn(), redisGetWorkTouchedElements: vi.fn(), redisGetWork: vi.fn() };
});

vi.mock('../../../src/database/middleware-loader', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, internalFindByIds: vi.fn() };
});

/** Build a minimal stream event carrying the given internal id. */
const event = (type: string, id = 'internal-1') => ({ type, version: '4', data: { extensions: { [STIX_EXT_OCTI]: { id } } } }) as any;

/** Build a minimal ref relationship created with an event element. */
const ref = (id: string, fromId: string, toId: string, toType = 'Label') => ({ internal_id: id, fromId, toId, toType });

/** Build the context of a worker processing a tracked work, as createGraphqlContext sets it. */
const trackedContext = (workId: string) => ({ ...testContext, workId, trackWorkTouchedIds: true, enrichedEntityId: 'enriched-1' });

describe('trackWorkTouchedElement', () => {
  beforeEach(() => {
    vi.mocked(redis.redisAddWorkTouchedElements).mockReset();
  });

  it('should ignore events outside of a work', async () => {
    await trackWorkTouchedElement({ ...testContext, trackWorkTouchedIds: true, enrichedEntityId: 'enriched-1' }, event('create'));
    expect(redis.redisAddWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should ignore works whose touched ids are not tracked', async () => {
    await trackWorkTouchedElement({ ...trackedContext('work_a'), trackWorkTouchedIds: false }, event('create'));
    await trackWorkTouchedElement({ ...testContext, workId: 'work_a', enrichedEntityId: 'enriched-1' }, event('create'));
    expect(redis.redisAddWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should ignore works without enriched entity', async () => {
    await trackWorkTouchedElement({ ...trackedContext('work_i'), enrichedEntityId: undefined }, event('create'));
    expect(redis.redisAddWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should record create and update events of tracked works', async () => {
    const context = trackedContext('work_b');
    await trackWorkTouchedElement(context, event('create', 'id-1'));
    await trackWorkTouchedElement(context, event('update', 'id-2'));
    expect(redis.redisAddWorkTouchedElements).toHaveBeenCalledWith('work_b', ['id-1'], { reservedId: 'enriched-1' });
    expect(redis.redisAddWorkTouchedElements).toHaveBeenCalledWith('work_b', ['id-2'], { reservedId: 'enriched-1' });
  });

  it('should ignore events without internal id', async () => {
    await trackWorkTouchedElement(trackedContext('work_r'), { type: 'create', version: '4', data: {} } as any);
    expect(redis.redisAddWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should record the refs starting or ending on the enriched entity with the event element', async () => {
    const refs = [ref('ref-contains', 'note-1', 'enriched-1', 'IPv4-Addr'), ref('ref-label', 'enriched-1', 'label-1')];
    await trackWorkTouchedElement(trackedContext('work_n'), event('create', 'note-1'), refs);
    expect(redis.redisAddWorkTouchedElements).toHaveBeenCalledWith('work_n', ['note-1', 'ref-contains', 'ref-label'], { reservedId: 'enriched-1' });
  });

  it('should ignore the refs of other entities', async () => {
    await trackWorkTouchedElement(trackedContext('work_o'), event('create', 'malware-1'), [ref('ref-label', 'malware-1', 'label-1')]);
    expect(redis.redisAddWorkTouchedElements).toHaveBeenCalledWith('work_o', ['malware-1'], { reservedId: 'enriched-1' });
  });

  it('should ignore the refs to users, as the investigation expand does', async () => {
    await trackWorkTouchedElement(trackedContext('work_p'), event('update', 'enriched-1'), [ref('ref-assignee', 'enriched-1', 'user-1', 'User')]);
    expect(redis.redisAddWorkTouchedElements).toHaveBeenCalledWith('work_p', ['enriched-1'], { reservedId: 'enriched-1' });
  });

  it('should ignore delete and merge events', async () => {
    const context = trackedContext('work_c');
    await trackWorkTouchedElement(context, event('delete'));
    await trackWorkTouchedElement(context, event('merge'));
    expect(redis.redisAddWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should never throw when redis fails', async () => {
    vi.mocked(redis.redisAddWorkTouchedElements).mockRejectedValue(new Error('redis down'));
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => logApp);
    await expect(trackWorkTouchedElement(trackedContext('work_e'), event('create'))).resolves.toBeUndefined();
    expect(warnSpy).toHaveBeenCalledWith('[WORK] Unable to track touched element', expect.objectContaining({ workId: 'work_e' }));
    warnSpy.mockRestore();
  });
});

describe('buildEnrichmentCompletion', () => {
  const enrichmentWork = { internal_id: 'work_k', event_type: 'INTERNAL_ENRICHMENT', investigation_id: 'investigation-1' };
  const STIX_LOOKUP = { type: [ABSTRACT_STIX_OBJECT, ABSTRACT_STIX_RELATIONSHIP], baseData: true };

  // Mocks the touched ids, the graph (null: no investigation), the element types and the enriched entity's refs
  const mockRun = (touchedIds: string[], onGraph: string[] | null, types: Record<string, string> = {}, enrichedRefs: Record<string, string | string[]> = {}) => {
    vi.mocked(redis.redisGetWorkTouchedElements).mockResolvedValue({ touched_ids: touchedIds });
    vi.mocked(loader.internalFindByIds).mockImplementation(async (_context, _user, ids, args) => {
      if (args?.type === ENTITY_TYPE_WORKSPACE) {
        return onGraph ? [{ investigated_entities_ids: onGraph }] : [];
      }
      return ids.map((id) => {
        if (types[id]) return { internal_id: id, entity_type: types[id] };
        return id === 'enriched-1' ? { internal_id: id, entity_type: 'Domain-Name', ...enrichedRefs } : undefined;
      }).filter(Boolean) as any;
    });
  };

  /** The investigation status the completion writes, undefined when it leaves it as it is. */
  const statusSet = (completion: { params: Record<string, unknown> }) => completion.params.investigation_status;

  beforeEach(() => {
    vi.mocked(redis.redisGetWorkTouchedElements).mockReset();
    vi.mocked(loader.internalFindByIds).mockReset();
    vi.mocked(redis.redisGetWork).mockReset().mockResolvedValue({ enriched_entity_id: 'enriched-1' });
  });

  it('should leave works of other kinds untouched', async () => {
    const completion = await buildEnrichmentCompletion(testContext, { ...enrichmentWork, internal_id: 'work_l', event_type: 'EXTERNAL_IMPORT' });
    expect(completion).toEqual({ source: '', params: {} });
    expect(redis.redisGetWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should leave enrichment works outside any investigation untouched', async () => {
    const completion = await buildEnrichmentCompletion(testContext, { internal_id: 'work_m', event_type: 'INTERNAL_ENRICHMENT' });
    expect(completion).toEqual({ source: '', params: {} });
    expect(redis.redisGetWorkTouchedElements).not.toHaveBeenCalled();
  });

  it('should replace the persisted ids with the ids read from redis', async () => {
    mockRun(['id-1', 'id-2'], ['id-1', 'id-2']);
    const completion = await buildEnrichmentCompletion(testContext, { ...enrichmentWork, touched_ids: ['id-1'] });
    expect(redis.redisGetWorkTouchedElements).toHaveBeenCalledWith('work_k');
    expect(completion.source).toContain('ctx._source.touched_ids = params.touched_ids;');
    expect(completion.source).toContain('params.touched_ids.size() >= ctx._source.touched_ids.size()');
    expect(completion.params).toEqual({ touched_ids: ['id-1', 'id-2'], investigation_status: 'DONE' });
  });

  it('should write done only when no concurrent completion has written a status yet', async () => {
    mockRun([], []);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(completion.source).toContain('if (ctx._source.investigation_status == null) { ctx._source.investigation_status = params.investigation_status; }');
  });

  it('should write to review unconditionally', async () => {
    mockRun(['org-1'], [], { 'org-1': 'Organization' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
    expect(completion.source).toContain('ctx._source.investigation_status = params.investigation_status;');
    expect(completion.source).not.toContain('investigation_status == null');
  });

  it('should put a work that touched nothing straight to done, without loading anything', async () => {
    mockRun([], ['enriched-1']);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
    expect(loader.internalFindByIds).not.toHaveBeenCalled();
  });

  it('should put a work whose touched elements are all on the graph to done, reading only the investigated ids as system', async () => {
    mockRun(['enriched-1', 'ip-1'], ['enriched-1', 'ip-1']);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
    expect(loader.internalFindByIds).toHaveBeenCalledOnce();
    expect(loader.internalFindByIds).toHaveBeenCalledWith(testContext, SYSTEM_USER, ['investigation-1'], {
      type: ENTITY_TYPE_WORKSPACE,
      baseData: true,
      baseFields: ['investigated_entities_ids'],
    });
  });

  it('should not count the enriched entity, even when it was removed from the graph', async () => {
    mockRun(['enriched-1'], []);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
    expect(loader.internalFindByIds).toHaveBeenCalledOnce();
  });

  it('should count labels, markings, author, external references and kill chain phases as property updates', async () => {
    const types = {
      'label-1': 'Label',
      'marking-1': 'Marking-Definition',
      'ref-label': 'object-label',
      'ref-marking': 'object-marking',
      'ref-author': 'created-by',
      'ref-external': 'external-reference',
      'ref-phase': 'kill-chain-phase',
    };
    mockRun(['enriched-1', ...Object.keys(types)], ['enriched-1'], types);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
  });

  it('should count the author the enrichment created and set as a property update', async () => {
    mockRun(['enriched-1', 'org-1', 'ref-author'], ['enriched-1'], { 'org-1': 'Organization', 'ref-author': 'created-by' }, { 'created-by': 'org-1' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
  });

  it('should count an update of the current author as a property update, even when its ref was not touched', async () => {
    mockRun(['org-1'], ['enriched-1'], { 'org-1': 'Organization' }, { 'created-by': 'org-1' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
  });

  it('should keep the status when a later completion only updated the author set by an earlier one', async () => {
    mockRun(['enriched-1', 'ref-author', 'org-1'], ['enriched-1'], { 'org-1': 'Organization' }, { 'created-by': 'org-1' });
    const completion = await buildEnrichmentCompletion(testContext, { ...enrichmentWork, investigation_status: 'DONE', touched_ids: ['enriched-1', 'ref-author'] });
    expect(statusSet(completion)).toBeUndefined();
    expect(loader.internalFindByIds).toHaveBeenLastCalledWith(testContext, SYSTEM_USER, ['org-1', 'enriched-1'], STIX_LOOKUP);
  });

  it('should put a work to review when the created identity is not the current author', async () => {
    mockRun(['enriched-1', 'org-1', 'org-2', 'ref-author'], ['enriched-1'], { 'org-1': 'Organization', 'org-2': 'Organization', 'ref-author': 'created-by' }, { 'created-by': 'org-1' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
  });

  it('should put a work to review when the enriched entity is gone, as its author cannot be known', async () => {
    mockRun(['org-1'], [], { 'org-1': 'Organization' });
    vi.mocked(loader.internalFindByIds).mockImplementation(async (_context, _user, ids, args) => {
      if (args?.type === ENTITY_TYPE_WORKSPACE) return [];
      return ids.filter((id) => id === 'org-1').map((id) => ({ internal_id: id, entity_type: 'Organization' })) as any;
    });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
  });

  it('should put a work to review when it created an entity that is not on the graph, even unlinked, loading only stix elements', async () => {
    mockRun(['enriched-1', 'org-1'], ['enriched-1'], { 'org-1': 'Organization' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
    expect(loader.internalFindByIds).toHaveBeenLastCalledWith(testContext, SYSTEM_USER, ['org-1', 'enriched-1'], STIX_LOOKUP);
  });

  it('should put a work to review for a new relationship to an entity already on the graph', async () => {
    mockRun(['enriched-1', 'rel-1'], ['enriched-1', 'ip-1'], { 'rel-1': 'resolves-to' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
  });

  it('should put a work to review for a ref that is not a property of the entity', async () => {
    mockRun(['enriched-1', 'ref-object'], ['enriched-1'], { 'ref-object': 'object' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
  });

  it('should ignore touched elements deleted since', async () => {
    mockRun(['enriched-1', 'deleted-1'], ['enriched-1']);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('DONE');
  });

  it('should compare with an empty graph when the investigation is gone', async () => {
    mockRun(['ip-1'], null, { 'ip-1': 'IPv4-Addr' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
  });

  it('should play safe and count the enriched entity when the work hash is gone from redis', async () => {
    vi.mocked(redis.redisGetWork).mockResolvedValue({});
    mockRun(['enriched-1'], [], { 'enriched-1': 'IPv4-Addr' });
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
    expect(loader.internalFindByIds).toHaveBeenLastCalledWith(testContext, SYSTEM_USER, ['enriched-1'], STIX_LOOKUP);
  });

  it('should put a reviewed work back to review when the new ids bring something new', async () => {
    mockRun(['id-1', 'id-2'], [], { 'id-1': 'Malware', 'id-2': 'IPv4-Addr' });
    const completion = await buildEnrichmentCompletion(testContext, { ...enrichmentWork, investigation_status: 'DONE', touched_ids: ['id-1'] });
    expect(statusSet(completion)).toEqual('TO_REVIEW');
    expect(loader.internalFindByIds).toHaveBeenLastCalledWith(testContext, SYSTEM_USER, ['id-2', 'enriched-1'], STIX_LOOKUP);
  });

  it.each(['DONE', 'TO_REVIEW'])('should keep the %s status when the new ids are only property updates', async (status) => {
    mockRun(['id-1', 'ref-label'], [], { 'id-1': 'Malware', 'ref-label': 'object-label' });
    const completion = await buildEnrichmentCompletion(testContext, { ...enrichmentWork, investigation_status: status, touched_ids: ['id-1'] });
    expect(statusSet(completion)).toBeUndefined();
    expect(completion.source).not.toContain('investigation_status');
    expect(completion.params).toEqual({ touched_ids: ['id-1', 'ref-label'] });
  });

  it('should keep the review status without loading anything when nothing new was touched', async () => {
    mockRun(['id-1', 'id-2'], []);
    const completion = await buildEnrichmentCompletion(testContext, { ...enrichmentWork, investigation_status: 'DONE', touched_ids: ['id-1', 'id-2'] });
    expect(statusSet(completion)).toBeUndefined();
    expect(loader.internalFindByIds).not.toHaveBeenCalled();
  });

  it('should put the work to review when the check fails, without failing the completion', async () => {
    mockRun(['ip-1'], []);
    vi.mocked(loader.internalFindByIds).mockRejectedValue(new Error('search down'));
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => logApp);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
    expect(completion.params).toEqual({ touched_ids: ['ip-1'], investigation_status: 'TO_REVIEW' });
    expect(warnSpy).toHaveBeenCalledWith('[WORK] Unable to tell whether an enrichment brought something new', expect.objectContaining({ workId: 'work_k' }));
    warnSpy.mockRestore();
  });

  it('should put the work to review when the work hash cannot be read', async () => {
    mockRun(['ip-1'], []);
    vi.mocked(redis.redisGetWork).mockRejectedValue(new Error('redis down'));
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => logApp);
    const completion = await buildEnrichmentCompletion(testContext, enrichmentWork);
    expect(statusSet(completion)).toEqual('TO_REVIEW');
    expect(warnSpy).toHaveBeenCalledOnce();
    warnSpy.mockRestore();
  });

  it('should fail the completion when the touched ids cannot be read', async () => {
    vi.mocked(redis.redisGetWorkTouchedElements).mockRejectedValue(new Error('redis down'));
    await expect(buildEnrichmentCompletion(testContext, enrichmentWork)).rejects.toThrow('redis down');
  });
});
