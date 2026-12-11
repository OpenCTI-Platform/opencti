// region static graphql modules, need to be imported before everything
import '../../src/modules/index';
// import managers
import '../../src/manager/index';
// endregion
import { initializeBucket } from '../../src/database/raw-file-storage';
import { deleteQueues } from '../../src/domain/connector';
import { elDeleteIndices, elPlatformIndices, initializeSchema } from '../../src/database/engine';
import { wait } from '../../src/database/utils';
import { createRedisClient } from '../../src/database/redis';
import { logApp, environment } from '../../src/config/conf';
import cacheManager from '../../src/manager/cacheManager';
import { initDefaultNotifiers } from '../../src/modules/notifier/notifier-domain';
import { initLockedUserEmailTemplate } from '../../src/modules/emailTemplate/emailTemplate-domain';
import { initializeInternalQueues } from '../../src/modules/connector/connector-rabbitmq';
import { executionContext, SYSTEM_USER } from '../../src/utils/access';
import { getSettingsFromDatabase } from '../../src/domain/settings';
import { patchAttribute } from '../../src/database/middleware';
import { ENTITY_TYPE_SETTINGS } from '../../src/schema/internalObject';
import { resetCacheForEntity } from '../../src/database/cache';
import type { BasicStoreSettings } from '../../src/types/settings';
import { initializeData } from '../../src/database/data-initialization';
import { startModules } from '../../src/managers';
import { deleteAllBucketContent } from '../../src/database/file-storage';
import { initExclusionListCache } from '../../src/database/exclusionListCache';
import { initLockFork } from '../../src/lock/master-lock';
import { ADMIN_USER, createTestUsers, isPlatformAlive, testContext } from '../utils/testQuery';
import { initializeStreamStack } from '../../src/database/stream/stream-handler';
import { initializeAuthenticationProviders } from '../../src/modules/authenticationProvider/providers';
import { initializeAdminUser } from '../../src/modules/user/user-domain';
import { checkSystemDependencies } from '../../src/boot-utils';

/**
 * This is run once before all tests (for setup) and after all (for teardown).
 *
 * Vitest setup is configurable with environment variables, as you can see in our package.json scripts
 *   INIT_TEST_PLATFORM=1 > cleanup the test platform, removing elastic indices, and setup it again
 *   SKIP_CLEANUP_PLATFORM=1 > skip cleanup, and directly start the platform
 *
 * run yarn test:dev:init to cleanup and reinit a test platform (it also provision the data)
 * run yarn test:dev:resume <file-pattern> to run directly some tests without cleanup and init of the test platform
 */

const { INIT_TEST_PLATFORM, SKIP_CLEANUP_PLATFORM } = process.env;

const initializePlatform = async () => {
  const context = executionContext('platform_test_initialization');
  logApp.info(`[vitest-global-setup] initializing platform with env=${environment}`);
  const stopTime = new Date().getTime();

  await initializeInternalQueues();
  await initializeStreamStack();
  await initializeBucket();
  await initializeSchema();
  await initializeData(context, true);
  // A new platform starts with the API Basic authentication disabled: the test HTTP clients still log in with it
  const settings = await getSettingsFromDatabase(context) as unknown as BasicStoreSettings;
  await patchAttribute(context, SYSTEM_USER, settings.id, ENTITY_TYPE_SETTINGS, { api_basic_auth_enabled: true });
  resetCacheForEntity(ENTITY_TYPE_SETTINGS);
  await initializeAdminUser(context);
  await initDefaultNotifiers(context);
  // As platformInit: the built-in template of the local authentication lockout emails
  await initLockedUserEmailTemplate(context);
  await initializeAuthenticationProviders(context);
  logApp.info(`[vitest-global-setup] Platform initialized in ${new Date().getTime() - stopTime} ms`);
};

const testPlatformStart = async () => {
  const stopTime = new Date().getTime();
  logApp.info('[vitest-global-setup] Starting platform');
  try {
    // Init the cache manager
    await cacheManager.start();
    // Init the exclusion list cache
    await initExclusionListCache();
    // Init the platform default if it was cleaned up
    if (!SKIP_CLEANUP_PLATFORM) {
      await initializePlatform();
    }
    // Init the modules
    await startModules();
    logApp.info(`[vitest-global-setup][time] Platform started in ${new Date().getTime() - stopTime} ms`);
  } catch (e) {
    logApp.error(e);
    process.exit(1);
  }
};

const platformClean = async () => {
  logApp.info('[vitest-global-setup] cleaning up platform');
  const stopTime = new Date().getTime();
  // Delete the bucket
  await deleteAllBucketContent(testContext, ADMIN_USER);
  // Delete all rabbitmq queues
  await deleteQueues(testContext, ADMIN_USER);
  // Remove all elastic indices
  const indices = await elPlatformIndices();
  await elDeleteIndices(indices.map((i: { index: number }) => i.index));
  // Delete redis streams
  const testRedisClient = await createRedisClient('reset');
  await testRedisClient.del('stream.opencti');
  testRedisClient.disconnect();
  logApp.info(`[vitest-global-setup][time] Platform cleaned up in ${new Date().getTime() - stopTime} ms`);
};

const waitPlatformIsAlive = async (): Promise<true> => {
  const startTime = new Date().getTime();
  const isAlive = await isPlatformAlive();
  if (!isAlive) {
    logApp.info('[vitest-global-setup] ping platform ...');
    await wait(1000);
    return waitPlatformIsAlive();
  }
  logApp.info(`[vitest-global-setup] platform is alive in ${new Date().getTime() - startTime} ms`);
  return true;
};

// The platform empties them (getPlatformHttpProxies): the forked test workers would inherit an empty http_proxy over test.json
const clearEmptiedProxyEnvironment = () => {
  delete process.env.HTTP_PROXY;
  delete process.env.HTTPS_PROXY;
  delete process.env.NO_PROXY;
};

export const setup = async () => {
  await checkSystemDependencies();
  initLockFork();

  // cleanup and setup a seeded platform, with all the tests users, ready to run some tests.
  if (INIT_TEST_PLATFORM) {
    logApp.info('[vitest-global-setup] only running test platform initialization');
    const stopTime = new Date().getTime();
    await platformClean();
    await testPlatformStart();
    await waitPlatformIsAlive();
    logApp.info('[vitest-global-setup] creating test users');
    await createTestUsers();
    logApp.info(`[vitest-global-setup] Test Platform initialization done in ${new Date().getTime() - stopTime} ms`);
    clearEmptiedProxyEnvironment();
    return;
  }

  if (!SKIP_CLEANUP_PLATFORM) {
    // Platform cleanup before executing tests
    logApp.info('[vitest-global-setup] Cleaning up test platform...');
    await platformClean();
  } else {
    logApp.info('[vitest-global-setup] !!! skipping platform cleanup and setup - database state is the same as your last run !!!');
  }
  // Start the platform
  await testPlatformStart();

  // setup tests users
  if (!SKIP_CLEANUP_PLATFORM) {
    const startTime = new Date().getTime();
    await waitPlatformIsAlive();
    logApp.info('[vitest-global-setup] Creating test users...');
    await createTestUsers();
    logApp.info(`[vitest-global-setup] User setup done in ${new Date().getTime() - startTime} ms`);
  }
  clearEmptiedProxyEnvironment();
};

export const teardown = async () => {
  // Better to let vite kill it in 5s than wait +60s for a gracefully stop.
};
