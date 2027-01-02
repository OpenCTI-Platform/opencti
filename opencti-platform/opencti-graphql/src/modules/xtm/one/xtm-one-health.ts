import { logApp } from '../../../config/conf';
import { RABBIT_QUEUE_PREFIX } from '../../../database/utils';
import { getCachedRabbitmqMetrics } from '../../../database/rabbitmq';
import { getEngineHealth } from '../../../database/engine';
import { connectorsForCache, findRegularlyPingingConnectors, isConnectorStopped } from '../../connector/connector-domain';
import { type ConnectorStarts, redisGetConnectorsHeartbeats, redisGetConnectorsStarts } from '../../connector/connector-redis';
import { withTimeout } from '../../../telemetry/platformHealthMetrics';
import type { AuthContext, AuthUser } from '../../../types/user';

// The format XTM One reads (XTM-One-Platform/xtm-one dev-docs/platform-health.md, section 5): every key is optional,
// and XTM One ignores a snapshot of another format or over 256 KB.
export const XTM_ONE_HEALTH_SCHEMA_VERSION = 1;
// XTM One keeps 500 connectors at most.
const MAX_CONNECTORS = 500;
const SEARCH_STATUSES = ['green', 'yellow', 'red'];

export interface XtmOneHealthConnector {
  id: string;
  name: string;
  // Expected to report: not stopped on purpose and pinging continuously, so a silent one is a stale one.
  active: boolean;
  updated_at?: string;
  queue_messages: number;
  // Registrations of the last 60 minutes and the latest one: many starts reveal a crash loop, which a recent heartbeat hides.
  // Left out when the starts are not expected (see findStartsReportingIds) or cannot be read, never sent as 0 instead.
  starts_last_hour?: number;
  last_started_at?: string;
}

export interface XtmOneHealthSnapshot {
  schema_version: number;
  connectors?: XtmOneHealthConnector[];
  rabbitmq?: { queue_messages: number; consumers: number };
  search_engine?: { status?: string; disk_used_percent?: number };
}

interface RabbitmqQueue {
  name: string;
  messages?: number;
  consumers?: number;
}

const toCount = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0);

const collect = async <T>(part: string, read: () => Promise<T>): Promise<T | undefined> => {
  try {
    return await withTimeout(read(), `Timeout collecting ${part}`);
  } catch (error: any) {
    // A part that cannot be read in time is left out: the snapshot rides on the registration heartbeat and never delays it.
    logApp.debug('[XTM One] Health snapshot part not collected', { part, cause: error?.message });
    return undefined;
  }
};

export const buildRabbitmqHealth = (stats: { consumers?: number; queues?: RabbitmqQueue[] }) => {
  const pushQueues = (stats.queues ?? []).filter((queue) => (queue?.name ?? '').startsWith(`${RABBIT_QUEUE_PREFIX}push_`));
  return {
    queue_messages: pushQueues.reduce((total, queue) => total + toCount(queue.messages), 0),
    consumers: Math.max(toCount(stats.consumers), ...pushQueues.map((queue) => toCount(queue.consumers))),
  };
};

const selectReportedConnectors = (registeredConnectors: any[]) => registeredConnectors
  .filter((connector) => connector && !connector.built_in && connector.id)
  .slice(0, MAX_CONNECTORS);

export const buildConnectorsHealth = (
  registeredConnectors: any[],
  pingingIds: Set<string>,
  queues: RabbitmqQueue[],
  heartbeats: Map<string, string>,
): XtmOneHealthConnector[] => {
  const messagesByQueue = new Map(queues.map((queue) => [queue.name, toCount(queue.messages)]));
  return selectReportedConnectors(registeredConnectors)
    .map((connector) => {
      const entry: XtmOneHealthConnector = {
        id: connector.id,
        name: connector.title || connector.name || connector.id,
        active: !isConnectorStopped(connector) && pingingIds.has(connector.internal_id),
        queue_messages: (messagesByQueue.get(`${RABBIT_QUEUE_PREFIX}push_${connector.id}`) ?? 0)
          + (messagesByQueue.get(`${RABBIT_QUEUE_PREFIX}listen_${connector.id}`) ?? 0),
      };
      const lastSeenAt = heartbeats.get(connector.internal_id);
      if (lastSeenAt) {
        entry.updated_at = lastSeenAt;
      }
      return entry;
    });
};

/**
 * The connectors whose starts are sent: neither stopped on purpose nor declared run and terminate, which start at each run.
 * Unlike `active`, no ping is required: a connector crashing before its first ping has no connector_info.
 */
export const findStartsReportingIds = (registeredConnectors: any[]): string[] => selectReportedConnectors(registeredConnectors)
  .filter((connector) => !isConnectorStopped(connector) && connector.connector_info?.run_and_terminate !== true)
  .map((connector) => connector.id);

export const addConnectorsStarts = (connectorsHealth: XtmOneHealthConnector[], starts: Map<string, ConnectorStarts>): XtmOneHealthConnector[] => {
  return connectorsHealth.map((connector) => {
    const connectorStarts = starts.get(connector.id);
    if (!connectorStarts) {
      return connector;
    }
    return {
      ...connector,
      starts_last_hour: connectorStarts.startsLastHour,
      ...(connectorStarts.lastStartedAt ? { last_started_at: connectorStarts.lastStartedAt } : {}),
    };
  });
};

export const buildSearchEngineHealth = (health: { status?: string; allocation?: Array<Record<string, unknown>> }) => {
  const engineHealth: { status?: string; disk_used_percent?: number } = {};
  if (health.status && SEARCH_STATUSES.includes(health.status)) {
    engineHealth.status = health.status;
  }
  // The fullest data node decides: the engine stops writing on a node past its flood stage watermark.
  const percents = (health.allocation ?? [])
    .map((node) => Number(node['disk.percent']))
    .filter((percent) => Number.isFinite(percent));
  if (percents.length > 0) {
    engineHealth.disk_used_percent = Math.min(100, Math.max(...percents));
  }
  return engineHealth;
};

/**
 * The health snapshot sent with the XTM One registration: connectors, broker and search engine, each collected on
 * its own and left out when it cannot be read. XTM One turns it into the findings of its Platform Health page.
 */
export const buildXtmOneHealthSnapshot = async (context: AuthContext, user: AuthUser): Promise<XtmOneHealthSnapshot> => {
  const snapshot: XtmOneHealthSnapshot = { schema_version: XTM_ONE_HEALTH_SCHEMA_VERSION };
  const stats = await collect('rabbitmq', () => getCachedRabbitmqMetrics(context, user) as Promise<{ consumers?: number; queues?: RabbitmqQueue[] }>);
  if (stats) {
    snapshot.rabbitmq = buildRabbitmqHealth(stats);
  }
  // connectorsForCache reads the stored connectors without their heartbeats: nothing here waits for the Redis reads below
  const registry = await collect('connectors', () => Promise.all([
    connectorsForCache(context, user),
    findRegularlyPingingConnectors(context, user),
  ]));
  if (registry) {
    const [registeredConnectors, pingingConnectors] = registry;
    // Collected on their own: the connectors are still sent when Redis cannot be read or does not answer in time
    const [heartbeats, starts] = await Promise.all([
      collect('connectors_heartbeats', redisGetConnectorsHeartbeats),
      collect('connectors_starts', () => redisGetConnectorsStarts(findStartsReportingIds(registeredConnectors))),
    ]);
    const pingingIds = new Set(pingingConnectors.map((connector) => connector.internal_id));
    const connectorsHealth = buildConnectorsHealth(registeredConnectors, pingingIds, stats?.queues ?? [], heartbeats ?? new Map());
    snapshot.connectors = starts ? addConnectorsStarts(connectorsHealth, starts) : connectorsHealth;
  }
  const engineHealth = await collect('search_engine', getEngineHealth);
  if (engineHealth) {
    const searchEngine = buildSearchEngineHealth(engineHealth);
    if (Object.keys(searchEngine).length > 0) {
      snapshot.search_engine = searchEngine;
    }
  }
  return snapshot;
};
