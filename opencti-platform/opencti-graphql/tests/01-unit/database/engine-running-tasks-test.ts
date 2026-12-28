import { beforeEach, describe, expect, it, vi } from 'vitest';

const { elkList, openList, FakeElkClient, FakeOpenClient } = vi.hoisted(() => {
  const elkListFn = vi.fn();
  const openListFn = vi.fn();
  class ElkClientStub {
    tasks = { list: elkListFn };

    ingest = { putPipeline: vi.fn(async () => ({})) };

    info = vi.fn(async () => ({ version: { distribution: 'elasticsearch', number: '8.19.0' }, tagline: 'You Know, for Search' }));
  }
  class OpenClientStub {
    tasks = { list: openListFn };

    ingest = { putPipeline: vi.fn(async () => ({ body: {} })) };

    info = vi.fn(async () => ({ body: { version: { distribution: 'opensearch', number: '2.11.0' }, tagline: 'The OpenSearch Project' } }));
  }
  return { elkList: elkListFn, openList: openListFn, FakeElkClient: ElkClientStub, FakeOpenClient: OpenClientStub };
});

vi.mock('@elastic/elasticsearch', () => ({ Client: FakeElkClient }));
vi.mock('@opensearch-project/opensearch', () => ({ Client: FakeOpenClient }));
vi.mock('@opensearch-project/opensearch/aws', () => ({ AwsSigv4Signer: vi.fn(() => ({})) }));

import conf from '../../../src/config/conf';
import { elListRunningTasks, searchEngineInit } from '../../../src/database/engine';

const initEngine = async (selector: 'elk' | 'opensearch') => {
  const realGet = conf.get.bind(conf);
  vi.spyOn(conf, 'get').mockImplementation((key?: string) => {
    if (key === 'elasticsearch:engine_client') return selector === 'elk' ? 'elasticsearch8' : 'opensearch';
    return realGet(key as string);
  });
  await searchEngineInit();
};

const listing = {
  nodes: {
    node1: { tasks: { 'node1:1': { description: 'update-by-query [inferred]' }, 'node1:2': {} } },
    node2: { tasks: { 'node2:7': { description: 'delete-by-query [other]' } } },
  },
};

describe('engine: elListRunningTasks', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  it('should list the running tasks of every node on ElasticSearch', async () => {
    elkList.mockResolvedValue(listing);
    await initEngine('elk');
    const tasks = await elListRunningTasks('*byquery');
    expect(elkList).toHaveBeenCalledWith({ actions: '*byquery', detailed: true });
    expect(tasks).toEqual([
      { id: 'node1:1', description: 'update-by-query [inferred]' },
      { id: 'node1:2', description: '' },
      { id: 'node2:7', description: 'delete-by-query [other]' },
    ]);
  });

  it('should list the running tasks on OpenSearch', async () => {
    openList.mockResolvedValue({ body: listing });
    await initEngine('opensearch');
    const tasks = await elListRunningTasks('*byquery');
    expect(tasks.map(({ id }) => id)).toEqual(['node1:1', 'node1:2', 'node2:7']);
  });

  it('should return no task when the listing has no nodes', async () => {
    elkList.mockResolvedValue({});
    await initEngine('elk');
    expect(await elListRunningTasks('*byquery')).toEqual([]);
  });

  it('should fail when a node did not answer', async () => {
    elkList.mockResolvedValue({ ...listing, node_failures: [{ type: 'failed_node_exception', reason: 'node2 unreachable' }] });
    await initEngine('elk');
    await expect(elListRunningTasks('*byquery')).rejects.toThrow('could not be listed completely');
  });

  it('should fail when a task could not be listed', async () => {
    openList.mockResolvedValue({ body: { ...listing, task_failures: [{ task_id: 7, node_id: 'node2', status: 'INTERNAL_SERVER_ERROR' }] } });
    await initEngine('opensearch');
    await expect(elListRunningTasks('*byquery')).rejects.toThrow('could not be listed completely');
  });
});
