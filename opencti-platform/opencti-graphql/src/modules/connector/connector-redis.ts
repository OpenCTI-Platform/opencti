import { v4 as uuidv4 } from 'uuid';
import { getClientBase, redisTx } from '../../database/redis';
import type { ConnectorInfoError } from './connector-types';

export interface ConnectorHealthMetrics {
  restart_count: number;
  started_at: string;
  last_update: string;
  is_in_reboot_loop: boolean;
}

export const redisSetConnectorLogs = async (connectorId: string, logs: string[]) => {
  await getClientBase().set(`connector-${connectorId}-logs`, JSON.stringify(logs));
};

export const redisGetConnectorLogs = async (connectorId: string): Promise<string[]> => {
  const rawLogs = await getClientBase().get(`connector-${connectorId}-logs`);
  return rawLogs ? JSON.parse(rawLogs) : [];
};

export const redisSetConnectorHealthMetrics = async (connectorId: string, metrics: ConnectorHealthMetrics) => {
  await getClientBase().set(`connector-${connectorId}-health`, JSON.stringify(metrics), 'EX', 300);
};

export const redisGetConnectorHealthMetrics = async (connectorId: string): Promise<ConnectorHealthMetrics | null> => {
  const rawMetrics = await getClientBase().get(`connector-${connectorId}-health`);
  return rawMetrics ? JSON.parse(rawMetrics) : null;
};

const MANAGED_CONNECTOR_AUTO_UPGRADE_STATUS_KEY = 'managed_connector_auto_upgrade_status';

export type ManagedConnectorAutoUpgradeStatus = {
  status: 'running' | 'ready' | 'failed';
  platformVersion: string;
  startedAt: number;
  completedAt?: number;
  error?: string;
};

export const redisGetManagedConnectorAutoUpgradeStatus = async (): Promise<ManagedConnectorAutoUpgradeStatus | null> => {
  const rawStatus = await getClientBase().get(MANAGED_CONNECTOR_AUTO_UPGRADE_STATUS_KEY);
  if (!rawStatus) {
    return null;
  }
  try {
    return JSON.parse(rawStatus) as ManagedConnectorAutoUpgradeStatus;
  } catch {
    return null;
  }
};

export const redisSetManagedConnectorAutoUpgradeStatus = async (status: ManagedConnectorAutoUpgradeStatus) => {
  await getClientBase().set(MANAGED_CONNECTOR_AUTO_UPGRADE_STATUS_KEY, JSON.stringify(status));
};

// region connector heartbeats
// Connector liveness is kept out of Elasticsearch so that no entity write (migration, auto-upgrade, edition...)
// can make a connector look alive: only a connector ping or registration records a heartbeat.
// Single sorted set (member: connector id, score: last heartbeat epoch ms) so that listing works in one call, cluster included.
const CONNECTOR_HEARTBEATS_KEY = 'connector_heartbeats';

export const redisSetConnectorHeartbeat = async (connectorId: string, lastSeenAt: string) => {
  await getClientBase().zadd(CONNECTOR_HEARTBEATS_KEY, new Date(lastSeenAt).getTime(), connectorId);
};

export const redisGetConnectorHeartbeat = async (connectorId: string): Promise<string | null> => {
  const score = await getClientBase().zscore(CONNECTOR_HEARTBEATS_KEY, connectorId);
  return score ? new Date(Number(score)).toISOString() : null;
};

export const redisGetConnectorsHeartbeats = async (): Promise<Map<string, string>> => {
  const membersWithScores = await getClientBase().zrange(CONNECTOR_HEARTBEATS_KEY, 0, -1, 'WITHSCORES');
  const heartbeats = new Map<string, string>();
  for (let i = 0; i < membersWithScores.length; i += 2) {
    heartbeats.set(membersWithScores[i], new Date(Number(membersWithScores[i + 1])).toISOString());
  }
  return heartbeats;
};

export const redisDeleteConnectorHeartbeat = async (connectorId: string) => {
  await getClientBase().zrem(CONNECTOR_HEARTBEATS_KEY, connectorId);
};
// endregion

// region connector starts
// A connector registers each time its process starts. Its recent registrations tell a crash loop, which its heartbeat hides:
// each registration is a heartbeat, so a connector crashing right after it always looks recently seen.
// One sorted set per connector (score: registration epoch ms). The shared hash tag keeps them all in one cluster slot,
// so that one pipeline reads them all.
export const CONNECTOR_STARTS_WINDOW_MS = 60 * 60 * 1000;
// Far above any crash loop worth telling apart: the count stops growing there.
export const CONNECTOR_STARTS_MAX = 500;
// Longer than the window: the last start of a stable connector stays known, and starts are only trimmed when a new one is recorded.
export const CONNECTOR_STARTS_TTL_SECONDS = 7 * 24 * 60 * 60;
export const connectorStartsKey = (connectorId: string) => `{connector_starts}:${connectorId}`;

export interface ConnectorStarts {
  startsLastHour: number;
  lastStartedAt: string | null;
}

export const redisAddConnectorStart = async (connectorId: string, startedAt: string) => {
  const key = connectorStartsKey(connectorId);
  const time = new Date(startedAt).getTime();
  const results = await redisTx(getClientBase(), (tx) => {
    // Unique member: two replicas can register in the same millisecond
    tx.zadd(key, time, `${time}-${uuidv4()}`);
    tx.zremrangebyscore(key, '-inf', time - CONNECTOR_STARTS_WINDOW_MS);
    tx.zremrangebyrank(key, 0, -(CONNECTOR_STARTS_MAX + 1));
    tx.expire(key, CONNECTOR_STARTS_TTL_SECONDS);
  });
  // A command failing inside the transaction does not reject it: its error is only in the results
  if (!results) {
    throw new Error('No result recording connector start');
  }
  const failure = results.find(([error]) => error);
  if (failure) {
    throw failure[0];
  }
};

// All or nothing: throws when a connector cannot be read, a missing count must never be taken for zero start.
export const redisGetConnectorsStarts = async (connectorIds: string[]): Promise<Map<string, ConnectorStarts>> => {
  const starts = new Map<string, ConnectorStarts>();
  if (connectorIds.length === 0) {
    return starts;
  }
  const windowStart = Date.now() - CONNECTOR_STARTS_WINDOW_MS;
  const pipeline = getClientBase().pipeline();
  connectorIds.forEach((connectorId) => {
    const key = connectorStartsKey(connectorId);
    pipeline.zcount(key, `(${windowStart}`, '+inf');
    pipeline.zrange(key, -1, -1, 'WITHSCORES');
  });
  const results = await pipeline.exec();
  const readResult = <T>(index: number): T => {
    const [error, value] = results?.[index] ?? [new Error('No result reading connectors starts')];
    if (error) {
      throw error;
    }
    return value as T;
  };
  connectorIds.forEach((connectorId, index) => {
    const startsLastHour = readResult<number>(index * 2);
    const [, lastScore] = readResult<string[]>(index * 2 + 1);
    starts.set(connectorId, { startsLastHour, lastStartedAt: lastScore ? new Date(Number(lastScore)).toISOString() : null });
  });
  return starts;
};

export const redisDeleteConnectorStarts = async (connectorId: string) => {
  await getClientBase().del(connectorStartsKey(connectorId));
};
// endregion

// region connector errors
// Errors reported on ping are transient and kept out of Elasticsearch: each explicit list replaces the previous one,
// and expires 10 minutes after the last ping that sent it.
export const CONNECTOR_ERRORS_TTL_SECONDS = 600;
export const connectorErrorsKey = (connectorId: string) => `connector-${connectorId}-errors`;

export const redisSetConnectorErrors = async (connectorId: string, errors: ConnectorInfoError[]) => {
  if (errors.length === 0) {
    await getClientBase().del(connectorErrorsKey(connectorId));
    return;
  }
  await getClientBase().set(connectorErrorsKey(connectorId), JSON.stringify(errors), 'EX', CONNECTOR_ERRORS_TTL_SECONDS);
};

export const redisGetConnectorErrors = async (connectorId: string): Promise<ConnectorInfoError[]> => {
  const rawErrors = await getClientBase().get(connectorErrorsKey(connectorId));
  return rawErrors ? JSON.parse(rawErrors) : [];
};

export const redisDeleteConnectorErrors = async (connectorId: string) => {
  await getClientBase().del(connectorErrorsKey(connectorId));
};
// endregion
