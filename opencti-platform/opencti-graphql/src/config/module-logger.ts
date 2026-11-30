import { logApp } from './conf';
import { type AppModule, buildErrorScope, type ErrorScope, levelForFault, resolveErrorContext } from './error-origin';

type LogMeta = Record<string, unknown>;

const MODULE_MESSAGE_PREFIX = '[OPENCTI-MODULE] ';

// The `[module]` tag of a message comes from `module`, never written by hand (RFC 0006 §4.7):
// `[OPENCTI-MODULE] Error while syncing catalog` is written `[OPENCTI-MODULE] [catalog] Error while syncing catalog`.
export const withModuleTagPrefix = (message: string, module?: AppModule): string => {
  if (!module) {
    return message;
  }
  const tag = `[${module}] `;
  const hasModulePrefix = message.startsWith(MODULE_MESSAGE_PREFIX);
  const rest = hasModulePrefix ? message.substring(MODULE_MESSAGE_PREFIX.length) : message;
  if (rest.startsWith(tag)) {
    return message;
  }
  return `${hasModulePrefix ? MODULE_MESSAGE_PREFIX : ''}${tag}${rest}`;
};

// A logger for the code of one module: every record carries `module`, and its message the `[module]` tag.
export const createModuleLogger = (module: AppModule) => ({
  debug: (message: string, meta: LogMeta = {}) => logApp.debug(withModuleTagPrefix(message, module), { ...meta, module }),
  info: (message: string, meta: LogMeta = {}) => logApp.info(withModuleTagPrefix(message, module), { ...meta, module }),
  warn: (message: string, meta: LogMeta = {}) => logApp.warn(withModuleTagPrefix(message, module), { ...meta, module }),
  error: (message: string, meta: LogMeta = {}) => logApp.error(withModuleTagPrefix(message, module), { ...meta, module }),
});

export type ModuleLogger = ReturnType<typeof createModuleLogger>;

// Log an error once, where it is caught for good: GraphQL and HTTP error handlers,
// manager run loops, stream and queue consumers.
// `fault`, `module` and the level are derived from the error, not chosen by the caller (RFC 0006 §4.6, option C):
// ERROR for a bug or a platform dependency failure, WARN for a failure the caller absorbs (`absorbed`),
// a remote endpoint, or rejected input. The message gets the `[module]` tag of the resolved module.
// The context the error picked up on its way (`withErrorContext`) goes under `error_context`.
export const logBoundaryError = (
  message: string,
  error: unknown,
  { entryModule, absorbed, ...meta }: LogMeta & { entryModule?: AppModule; absorbed?: boolean } = {},
): ErrorScope => {
  const scope = buildErrorScope(error, entryModule);
  const errorContext = resolveErrorContext(error);
  logApp[levelForFault(scope, { absorbed })](withModuleTagPrefix(message, scope.module), {
    ...meta,
    ...scope,
    ...(errorContext ? { error_context: errorContext } : {}),
    cause: error,
  });
  return scope;
};

// An operation whose failure the caller accepts: the failure is logged once with its fault
// (a bug stays ERROR, an unavailable dependency is WARN), then the caller continues.
// The explicit counterpart of the shared client rule "never swallow": the decision is visible at the call site.
export const bestEffort = async <T>(
  operation: string,
  call: () => Promise<T>,
  { entryModule, ...meta }: LogMeta & { entryModule?: AppModule } = {},
): Promise<T | undefined> => {
  try {
    return await call();
  } catch (error) {
    logBoundaryError('[BEST-EFFORT] Operation failed, continuing', error, { ...meta, operation, entryModule, absorbed: true });
    return undefined;
  }
};
