import { GraphQLError } from 'graphql';
import { logApp } from '../config/conf';
import { AUTH_REQUIRED, FORBIDDEN_ACCESS, InternalSubscriptionError, muteError, TOO_MANY_SUBSCRIPTIONS } from '../config/errors';

// region error
// Errors sent to the client as they are: they tell it to log in again, or that its socket is full.
const KEPT_ERROR_CODES = new Set<unknown>([FORBIDDEN_ACCESS, AUTH_REQUIRED, TOO_MANY_SUBSCRIPTIONS]);

// graphql-ws only treats the value returned by onSubscribe as errors when every item is a GraphQLError:
// anything else makes it throw and close the whole socket. Any other error gets a fixed message,
// as the original one can carry internals (a Redis key, a host...).
export const toSubscriptionError = (error: unknown): GraphQLError => {
  if (error instanceof GraphQLError && KEPT_ERROR_CODES.has(error.extensions?.code)) {
    return error;
  }
  const subscriptionError = InternalSubscriptionError();
  // Counted by the failure log: not logged again, with its stack, when it is sent to the client
  muteError(subscriptionError);
  return subscriptionError;
};
// endregion

// A slice or a concatenation of a string can keep the whole original string alive in V8:
// what the client sends is copied into an independent string before it is kept.
export const copyString = (value: string): string => Buffer.from(value, 'utf8').toString('utf8');

// region operation name
// The operation name comes from the client: only a bounded GraphQL name reaches the logs.
const MAX_OPERATION_NAME_LENGTH = 100;
const GRAPHQL_NAME = /^[_A-Za-z][_0-9A-Za-z]*$/;
export const ANONYMOUS_OPERATION = '<anonymous>';
export const INVALID_OPERATION = '<invalid>';

export const boundOperationName = (operationName: unknown): string => {
  if (operationName === undefined || operationName === null || operationName === '') {
    return ANONYMOUS_OPERATION;
  }
  if (typeof operationName !== 'string') {
    return INVALID_OPERATION;
  }
  const name = operationName.slice(0, MAX_OPERATION_NAME_LENGTH);
  if (!GRAPHQL_NAME.test(name)) {
    return INVALID_OPERATION;
  }
  return copyString(name.length < operationName.length ? `${name}...` : name);
};
// endregion

// region failure log
const MAX_USER_AGENT_LENGTH = 256;
const MAX_CODE_LENGTH = 64;
const MAX_IP_LENGTH = 64;

export interface FailureRequest {
  ip?: string;
  socket?: { remoteAddress?: string };
  headers?: Record<string, string | string[] | undefined>;
}

interface FailureSample {
  sample_ip?: string;
  sample_user_agent?: string;
}

interface FailureEntry {
  operation: string;
  code: string;
  count: number;
  sample: FailureSample;
}

const sampleOf = (request: FailureRequest | undefined): FailureSample => {
  if (!request) {
    return {};
  }
  let ip: string | undefined;
  try {
    // Resolved behind the trusted proxies when the upgrade request has the express request API
    ip = request.ip ?? request.socket?.remoteAddress;
  } catch {
    ip = request.socket?.remoteAddress;
  }
  const userAgent = request.headers?.['user-agent'];
  return {
    sample_ip: typeof ip === 'string' ? copyString(ip.slice(0, MAX_IP_LENGTH)) : undefined,
    sample_user_agent: typeof userAgent === 'string' ? copyString(userAgent.slice(0, MAX_USER_AGENT_LENGTH)) : undefined,
  };
};

export interface WsFailureLogOptions {
  // Distinct (operation, code) pairs counted in one period; the next ones go to the overflow bucket
  maxPairs?: number;
  // Warnings written per period, the summary of the others included
  maxWarnings?: number;
  flushIntervalMs?: number;
  logger?: { warn: (message: string, meta?: object) => void };
}

// Counts the failed subscribe messages per operation and error code, and logs them as warnings once per period.
// One warning per pair instead of one stack per failure: a burst of failures costs a bounded amount of memory and logs.
// Never logs the stack nor the session id, which is a credential.
export const createWsFailureLog = (options: WsFailureLogOptions = {}) => {
  const maxPairs = options.maxPairs ?? 200;
  const maxWarnings = Math.max(1, options.maxWarnings ?? 20);
  const flushIntervalMs = options.flushIntervalMs ?? 10_000;
  const logger = options.logger ?? logApp;
  const entries = new Map<string, FailureEntry>();
  let overflowCount = 0;
  let overflowSample: FailureSample = {};
  let timer: NodeJS.Timeout | undefined;

  const flush = () => {
    if (timer) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (entries.size === 0 && overflowCount === 0) {
      return;
    }
    const sorted = Array.from(entries.values()).sort((a, b) => b.count - a.count);
    const needsSummary = overflowCount > 0 || sorted.length > maxWarnings;
    const detailedCount = needsSummary ? Math.min(sorted.length, maxWarnings - 1) : sorted.length;
    const period = flushIntervalMs / 1000;
    for (let i = 0; i < detailedCount; i += 1) {
      const { operation, code, count, sample } = sorted[i];
      logger.warn('[GRAPHQL] WebSocket subscribe failed', { operation, code, count, period_s: period, ...sample });
    }
    if (needsSummary) {
      const omitted = sorted.slice(detailedCount);
      const omittedCount = omitted.reduce((total, entry) => total + entry.count, 0);
      logger.warn('[GRAPHQL] WebSocket subscribe failed, other operations', {
        count: omittedCount + overflowCount,
        omitted_pairs: omitted.length,
        overflow_count: overflowCount,
        period_s: period,
        ...(omitted.length > 0 ? omitted[0].sample : overflowSample),
      });
    }
    entries.clear();
    overflowCount = 0;
    overflowSample = {};
  };

  const schedule = () => {
    if (!timer) {
      timer = setTimeout(flush, flushIntervalMs);
      // The aggregation must never keep the process alive
      timer.unref();
    }
  };

  const record = (operationName: unknown, code: unknown, request?: FailureRequest) => {
    const operation = boundOperationName(operationName);
    const errorCode = typeof code === 'string' ? copyString(code.slice(0, MAX_CODE_LENGTH)) : 'UNKNOWN';
    const key = `${errorCode}:${operation}`;
    const entry = entries.get(key);
    if (entry) {
      entry.count += 1;
    } else if (entries.size < maxPairs) {
      entries.set(key, { operation, code: errorCode, count: 1, sample: sampleOf(request) });
    } else {
      if (overflowCount === 0) {
        overflowSample = sampleOf(request);
      }
      overflowCount += 1;
    }
    schedule();
  };

  return { record, flush };
};

export const wsFailureLog = createWsFailureLog();
// endregion
