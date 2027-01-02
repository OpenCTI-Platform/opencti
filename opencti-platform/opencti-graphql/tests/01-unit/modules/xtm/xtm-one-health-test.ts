import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (must be declared before imports) ─────────────────────────────

vi.mock('../../../../src/config/conf', () => ({
  default: { get: vi.fn() },
  logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

vi.mock('../../../../src/database/utils', () => ({
  RABBIT_QUEUE_PREFIX: '',
}));

vi.mock('../../../../src/database/rabbitmq', () => ({
  getCachedRabbitmqMetrics: vi.fn(),
  rabbitMQIsAlive: vi.fn(),
}));

vi.mock('../../../../src/database/engine', () => ({
  getEngineHealth: vi.fn(),
  isEngineAlive: vi.fn(),
}));

vi.mock('../../../../src/database/redis', () => ({ redisGetPlatformUsageMetrics: vi.fn(), redisIsAlive: vi.fn() }));
vi.mock('../../../../src/database/raw-file-storage', () => ({ isStorageAlive: vi.fn() }));
vi.mock('../../../../src/config/tracing', () => ({ meterManager: {} }));

vi.mock('../../../../src/modules/connector/connector-domain', () => ({
  connectorsForCache: vi.fn(),
  findRegularlyPingingConnectors: vi.fn(),
  isConnectorStopped: (connector: any) => connector.manager_requested_status === 'stopped',
}));

vi.mock('../../../../src/modules/connector/connector-redis', () => ({
  redisGetConnectorsHeartbeats: vi.fn(async () => new Map()),
  redisGetConnectorsStarts: vi.fn(async () => new Map()),
}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import { getCachedRabbitmqMetrics } from '../../../../src/database/rabbitmq';
import { getEngineHealth } from '../../../../src/database/engine';
import { connectorsForCache, findRegularlyPingingConnectors } from '../../../../src/modules/connector/connector-domain';
import { redisGetConnectorsHeartbeats, redisGetConnectorsStarts } from '../../../../src/modules/connector/connector-redis';
import { buildConnectorsHealth, buildRabbitmqHealth, buildSearchEngineHealth, buildXtmOneHealthSnapshot } from '../../../../src/modules/xtm/one/xtm-one-health';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = {} as AuthContext;
const user = { id: 'user-1' } as AuthUser;

const queues = [
  { name: 'push_c1', messages: 40, consumers: 3 },
  { name: 'listen_c1', messages: 2, consumers: 1 },
  { name: 'push_c2', messages: 0, consumers: 3 },
  { name: 'listen_c2', messages: 5, consumers: 1 },
];

describe('XTM One health snapshot', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should sum the messages waiting in the push queues and keep their consumers', () => {
    expect(buildRabbitmqHealth({ consumers: 3, queues })).toEqual({ queue_messages: 40, consumers: 3 });
  });

  it('should report no consumer when no push queue is read', () => {
    expect(buildRabbitmqHealth({ consumers: 0, queues: [{ name: 'push_c1', messages: 12, consumers: 0 }] }))
      .toEqual({ queue_messages: 12, consumers: 0 });
  });

  it('should describe each connector with its liveness, last heartbeat and queued messages', () => {
    const registered = [
      { id: 'c1', internal_id: 'c1', name: 'MITRE', title: 'MITRE ATT&CK' },
      { id: 'c2', internal_id: 'c2', name: 'Stopped', manager_requested_status: 'stopped', catalog_id: 'x' },
      { id: 'c3', internal_id: 'c3', name: 'Run and terminate' },
      { id: 'built', internal_id: 'built', name: 'Built-in', built_in: true },
    ];
    const health = buildConnectorsHealth(registered, new Set(['c1', 'c2']), queues, new Map([['c1', '2026-11-20T00:00:00.000Z']]));
    expect(health).toEqual([
      { id: 'c1', name: 'MITRE ATT&CK', active: true, updated_at: '2026-11-20T00:00:00.000Z', queue_messages: 42 },
      { id: 'c2', name: 'Stopped', active: false, queue_messages: 5 },
      { id: 'c3', name: 'Run and terminate', active: false, queue_messages: 0 },
    ]);
  });

  it('should keep a known search engine status and the fullest data node disk', () => {
    expect(buildSearchEngineHealth({ status: 'yellow', allocation: [{ 'disk.percent': '40' }, { 'disk.percent': '87' }, { node: 'UNASSIGNED' }] }))
      .toEqual({ status: 'yellow', disk_used_percent: 87 });
    expect(buildSearchEngineHealth({ status: 'unknown', allocation: [] })).toEqual({});
  });

  it('should leave out a part that cannot be read and still return the others', async () => {
    vi.mocked(getCachedRabbitmqMetrics).mockRejectedValue(new Error('broker unreachable'));
    vi.mocked(connectorsForCache).mockResolvedValue([{ id: 'c1', internal_id: 'c1', name: 'MITRE' }] as any);
    vi.mocked(findRegularlyPingingConnectors).mockResolvedValue([{ internal_id: 'c1' }] as any);
    vi.mocked(getEngineHealth).mockResolvedValue({ status: 'green', allocation: [{ 'disk.percent': '12' }] });

    const snapshot = await buildXtmOneHealthSnapshot(context, user);

    expect(snapshot).toEqual({
      schema_version: 1,
      connectors: [{ id: 'c1', name: 'MITRE', active: true, queue_messages: 0 }],
      search_engine: { status: 'green', disk_used_percent: 12 },
    });
  });

  describe('connectors starts', () => {
    const registered = [
      { id: 'looping', internal_id: 'looping', name: 'Looping', connector_info: { run_and_terminate: false } },
      { id: 'never-pinged', internal_id: 'never-pinged', name: 'Never pinged' },
      { id: 'stable', internal_id: 'stable', name: 'Stable', connector_info: { run_and_terminate: false } },
      { id: 'stopped', internal_id: 'stopped', name: 'Stopped', manager_requested_status: 'stopped' },
      { id: 'run', internal_id: 'run', name: 'Run and terminate', connector_info: { run_and_terminate: true } },
      { id: 'built', internal_id: 'built', name: 'Built-in', built_in: true },
    ];

    beforeEach(() => {
      vi.mocked(getCachedRabbitmqMetrics).mockRejectedValue(new Error('broker unreachable'));
      vi.mocked(getEngineHealth).mockRejectedValue(new Error('down'));
      vi.mocked(connectorsForCache).mockResolvedValue(registered as any);
      vi.mocked(findRegularlyPingingConnectors).mockResolvedValue([{ internal_id: 'looping' }, { internal_id: 'stable' }] as any);
    });

    it('should send the starts of the connectors expected to stay up, even never pinged, in one read', async () => {
      vi.mocked(redisGetConnectorsStarts).mockResolvedValueOnce(new Map([
        ['looping', { startsLastHour: 12, lastStartedAt: '2026-12-25T09:55:00.000Z' }],
        ['never-pinged', { startsLastHour: 9, lastStartedAt: '2026-12-25T09:50:00.000Z' }],
        ['stable', { startsLastHour: 0, lastStartedAt: null }],
      ]));

      const snapshot = await buildXtmOneHealthSnapshot(context, user);

      expect(redisGetConnectorsStarts).toHaveBeenCalledTimes(1);
      expect(redisGetConnectorsStarts).toHaveBeenCalledWith(['looping', 'never-pinged', 'stable']);
      expect(snapshot.connectors).toEqual([
        { id: 'looping', name: 'Looping', active: true, queue_messages: 0, starts_last_hour: 12, last_started_at: '2026-12-25T09:55:00.000Z' },
        { id: 'never-pinged', name: 'Never pinged', active: false, queue_messages: 0, starts_last_hour: 9, last_started_at: '2026-12-25T09:50:00.000Z' },
        { id: 'stable', name: 'Stable', active: true, queue_messages: 0, starts_last_hour: 0 },
        { id: 'stopped', name: 'Stopped', active: false, queue_messages: 0 },
        { id: 'run', name: 'Run and terminate', active: false, queue_messages: 0 },
      ]);
    });

    it('should still send the connectors, without any start, when the starts cannot be read', async () => {
      vi.mocked(redisGetConnectorsStarts).mockRejectedValueOnce(new Error('redis unreachable'));

      const { connectors: sent } = await buildXtmOneHealthSnapshot(context, user);

      expect(sent).toHaveLength(5);
      sent?.forEach((connector) => {
        expect(connector).not.toHaveProperty('starts_last_hour');
        expect(connector).not.toHaveProperty('last_started_at');
      });
    });

    it('should send the last heartbeats even when the starts cannot be read', async () => {
      vi.mocked(redisGetConnectorsHeartbeats).mockResolvedValueOnce(new Map([['looping', '2026-12-25T09:55:00.000Z']]));
      vi.mocked(redisGetConnectorsStarts).mockRejectedValueOnce(new Error('redis unreachable'));

      const { connectors: sent } = await buildXtmOneHealthSnapshot(context, user);

      expect(sent?.[0]).toEqual({ id: 'looping', name: 'Looping', active: true, updated_at: '2026-12-25T09:55:00.000Z', queue_messages: 0 });
    });

    it('should still send the connectors when Redis answers neither the heartbeats nor the starts in time', async () => {
      vi.useFakeTimers();
      vi.mocked(redisGetConnectorsHeartbeats).mockReturnValueOnce(new Promise(() => {}));
      vi.mocked(redisGetConnectorsStarts).mockReturnValueOnce(new Promise(() => {}));

      const pending = buildXtmOneHealthSnapshot(context, user);
      await vi.advanceTimersByTimeAsync(15_000);

      const { connectors: sent } = await pending;
      expect(sent).toHaveLength(5);
      expect(sent?.[0]).toEqual({ id: 'looping', name: 'Looping', active: true, queue_messages: 0 });
    });
  });

  it('should leave out a part that does not answer in time and still return the others', async () => {
    vi.useFakeTimers();
    vi.mocked(getCachedRabbitmqMetrics).mockResolvedValue({ consumers: 3, queues } as any);
    vi.mocked(connectorsForCache).mockResolvedValue([]);
    vi.mocked(findRegularlyPingingConnectors).mockResolvedValue([]);
    vi.mocked(getEngineHealth).mockReturnValue(new Promise(() => {}));

    const pending = buildXtmOneHealthSnapshot(context, user);
    await vi.advanceTimersByTimeAsync(15_000);

    expect(await pending).toEqual({ schema_version: 1, rabbitmq: { queue_messages: 40, consumers: 3 }, connectors: [] });
  });

  it('should return the bare format when nothing can be read', async () => {
    vi.mocked(getCachedRabbitmqMetrics).mockRejectedValue(new Error('down'));
    vi.mocked(connectorsForCache).mockRejectedValue(new Error('down'));
    vi.mocked(findRegularlyPingingConnectors).mockResolvedValue([]);
    vi.mocked(getEngineHealth).mockRejectedValue(new Error('down'));

    expect(await buildXtmOneHealthSnapshot(context, user)).toEqual({ schema_version: 1 });
  });
});
