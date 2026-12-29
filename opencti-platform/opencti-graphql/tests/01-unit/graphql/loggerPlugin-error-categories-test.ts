import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { GraphQLError } from 'graphql';

// loggerPlugin.js decides the log level and the audit event of a GraphQL error from its extensions.code,
// and the REST endpoints (TAXII, feeds) answer with its http_status: both must match what happened.
vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/config/conf')>();
  return {
    ...actual,
    logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
    booleanConf: () => false,
    appLogExtendedErrors: false,
  };
});

vi.mock('../../../src/domain/settings', () => ({
  getMemoryStatistics: vi.fn(() => ({})),
}));

vi.mock('../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));

import loggerPlugin from '../../../src/graphql/loggerPlugin';
import { logApp } from '../../../src/config/conf';
import { AccessRequiredError, ValidationError } from '../../../src/config/errors';
import { publishUserAction } from '../../../src/listener/UserActionListener';

const buildRequestContext = (graphQLError: GraphQLError) => ({
  request: { variables: {}, query: 'mutation {}' },
  operationName: 'CreateEntity',
  operation: { operation: 'mutation' },
  contextValue: { user: { id: 'test-user' } },
  errors: [graphQLError],
});

const logLevelOf = async (graphQLError: GraphQLError) => {
  const listener = loggerPlugin.requestDidStart();
  await listener.willSendResponse(buildRequestContext(graphQLError));
  const levels = (['error', 'warn', 'info'] as const).filter((level) => vi.mocked(logApp[level]).mock.calls.length > 0);
  expect(levels.length).toBeLessThanOrEqual(1);
  return levels[0] ?? 'none';
};

describe('loggerPlugin - error categories', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each([
    {
      title: 'an input that fails validation',
      error: ValidationError('You cant create a relation with a stop_time less than the start_time', 'stop_time'),
      level: 'warn',
      httpStatus: 400,
    },
    {
      title: 'an entity that exists but requires an access request',
      error: AccessRequiredError('Restricted entity already exists, you can request access', { entityIds: ['id'] }),
      level: 'warn',
      httpStatus: 403,
    },
  ])('should log $title at $level and answer $httpStatus', async ({ error, level, httpStatus }) => {
    expect(await logLevelOf(error)).toEqual(level);
    expect(error.extensions.data).toMatchObject({ http_status: httpStatus });
    expect(publishUserAction).not.toHaveBeenCalled();
  });
});
