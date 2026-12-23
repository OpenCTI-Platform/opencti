import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import platformInit from '../../src/initialization';
import * as engine from '../../src/database/engine';
import * as redis from '../../src/database/redis';
import * as middleware from '../../src/database/middleware';
import * as exclusionListCache from '../../src/database/exclusionListCache';
import * as dataInitialization from '../../src/database/data-initialization';
import * as streamHandler from '../../src/database/stream/stream-handler';
import * as connectorRabbitmq from '../../src/modules/connector/connector-rabbitmq';
import * as entitySetting from '../../src/modules/entitySetting/entitySetting-domain';
import * as managerConfiguration from '../../src/modules/managerConfiguration/managerConfiguration-domain';
import * as decayRule from '../../src/modules/decayRule/decayRule-domain';
import * as emailTemplate from '../../src/modules/emailTemplate/emailTemplate-domain';
import * as userDomain from '../../src/modules/user/user-domain';
import * as providers from '../../src/modules/authenticationProvider/providers';
import * as masterLock from '../../src/lock/master-lock';

// The migrations are loaded through a glob import that only the build resolves
vi.mock('../../src/database/migration', () => ({ applyMigration: vi.fn(), lastAvailableMigrationTime: vi.fn() }));

describe('Platform start with the short ID counters', () => {
  const unlock = vi.fn();

  // Every other step of the start of an existing platform succeeds
  beforeEach(() => {
    vi.spyOn(masterLock, 'lockResources').mockResolvedValue({ unlock } as unknown as Awaited<ReturnType<typeof masterLock.lockResources>>);
    // The migration status makes it an existing platform, no settings: no password history to clean
    vi.spyOn(middleware, 'loadEntity').mockImplementation(async (_context, _user, types) => (
      types.includes('MigrationStatus') ? { id: 'migration-status' } : undefined
    ) as unknown as never);
    vi.spyOn(dataInitialization, 'patchPlatformId').mockResolvedValue(undefined);
    vi.spyOn(engine, 'elUpdateIndicesMappings').mockResolvedValue(undefined as never);
    vi.spyOn(connectorRabbitmq, 'initializeInternalQueues').mockResolvedValue(undefined as never);
    vi.spyOn(connectorRabbitmq, 'enforceQueuesConsistency').mockResolvedValue(undefined as never);
    vi.spyOn(streamHandler, 'initializeStreamStack').mockResolvedValue(undefined as never);
    vi.spyOn(userDomain, 'initializeAdminUser').mockResolvedValue(undefined as never);
    vi.spyOn(entitySetting, 'initCreateEntitySettings').mockResolvedValue(undefined as never);
    vi.spyOn(managerConfiguration, 'initManagerConfigurations').mockResolvedValue(undefined as never);
    vi.spyOn(decayRule, 'initDecayRules').mockResolvedValue(undefined as never);
    vi.spyOn(emailTemplate, 'initLockedUserEmailTemplate').mockResolvedValue(undefined as never);
    vi.spyOn(exclusionListCache, 'initExclusionListCache').mockResolvedValue(undefined as never);
    vi.spyOn(providers, 'initializeAuthenticationProviders').mockResolvedValue(undefined as never);
    vi.spyOn(engine, 'elRawSearch').mockResolvedValue({ aggregations: { types: { buckets: [] } } });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    unlock.mockClear();
  });

  it('RFC-OCTI-0025/TST-004 should raise the seven counters, then go on with the start', async () => {
    const raise = vi.spyOn(redis, 'redisSequenceRaiseTo').mockResolvedValue(0);
    await expect(platformInit()).resolves.toBe(true);
    expect(raise).toHaveBeenCalledTimes(7);
    expect(providers.initializeAuthenticationProviders).toHaveBeenCalledTimes(1);
  });

  it('RFC-OCTI-0025/TST-004 should fail to start when a counter cannot be raised', async () => {
    vi.spyOn(redis, 'redisSequenceRaiseTo').mockRejectedValue(new Error('Connection is closed.'));
    await expect(platformInit()).rejects.toThrow('Connection is closed.');
    expect(providers.initializeAuthenticationProviders).not.toHaveBeenCalled();
    expect(unlock).toHaveBeenCalledTimes(1);
  });
});
