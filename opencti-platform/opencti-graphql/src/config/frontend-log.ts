import type { FrontendLogInput } from '../generated/graphql';
import { type Dependency, type ErrorFault, levelForFault } from './error-origin';

const FRONTEND_LOG_LEVELS = {
  DEBUG: 'debug',
  INFO: 'info',
  WARN: 'warn',
  ERROR: 'error',
} as const;

// A record the UI classified (RFC 0006) takes its level from its fault and dependency, exactly as a backend
// record does (§4.6, option C): the level policy has a single implementation. A record without fault keeps
// the UI's level.
export const toFrontendLogEntry = (log: FrontendLogInput) => {
  const { timestamp, level, message, eventName, data, exception, module, entryModule, dependency } = log;
  const fault = log.fault as ErrorFault | null | undefined;
  return {
    level: fault ? levelForFault({ fault, dependency: (dependency ?? undefined) as Dependency | undefined }) : (FRONTEND_LOG_LEVELS[level] ?? 'error'),
    message,
    meta: {
      client_timestamp: timestamp,
      event_name: eventName,
      data,
      exception,
      ...(fault ? { fault } : {}),
      ...(module ? { module } : {}),
      ...(entryModule ? { entry_module: entryModule } : {}),
      ...(fault === 'infra' && dependency ? { dependency } : {}),
    },
  };
};
