// Admin user initialization
import { v4 as uuidv4 } from 'uuid';
import semver from 'semver';
import { elUpdateIndicesMappings, ES_INIT_MAPPING_MIGRATION, ES_IS_INIT_MIGRATION, initializeSchema } from './database/engine';
import { initializeBucket } from './database/raw-file-storage';
import { enforceQueuesConsistency, initializeInternalQueues } from './modules/connector/connector-rabbitmq';
import { ENABLED_FEATURE_FLAGS, GRAPHQL_SECURE_BY_DEFAULT, logApp, PLATFORM_VERSION, TLS_REJECT_UNAUTHORIZED } from './config/conf';
import { initDefaultNotifiers } from './modules/notifier/notifier-domain';
import { ENTITY_TYPE_MIGRATION_STATUS, ENTITY_TYPE_SETTINGS } from './schema/internalObject';
import { applyMigration, lastAvailableMigrationTime } from './database/migration';
import { createEntity, loadEntity } from './database/middleware';
import { ConfigurationError, LockTimeoutError, TYPE_LOCK_ERROR, UnsupportedError } from './config/errors';
import { executionContext, SYSTEM_USER } from './utils/access';
import { initCreateEntitySettings } from './modules/entitySetting/entitySetting-domain';
import { initDecayRules } from './modules/decayRule/decayRule-domain';
import { initManagerConfigurations } from './modules/managerConfiguration/managerConfiguration-domain';
import { initializeData, patchPlatformId } from './database/data-initialization';
import { initExclusionListCache } from './database/exclusionListCache';
import { initFintelTemplates } from './modules/fintelTemplate/fintelTemplate-domain';
import { initLockedUserEmailTemplate } from './modules/emailTemplate/emailTemplate-domain';
import { lockResources } from './lock/master-lock';
import { loadEntityMetricsConfiguration } from './modules/metrics/metrics-utils';
import { initializeStreamStack } from './database/stream/stream-handler';
import { initializeAuthenticationProviders } from './modules/authenticationProvider/providers';
import { initializeAdminUser } from './modules/user/user-domain';
import { cleanUpPasswordHistoryWhenDisabled } from './modules/user/user-password-history';
import { isAuthenticationSecureByDefault } from './modules/user/user-basic-auth';
import { getHttpMaxRedirects, getInvalidHttpMaxRedirects, isCrossOriginPublicStreamAllowed, isHttpSecureByDefault, isTrustOnlyListedProxies } from './http/httpConfig';
import { checkTrustedProxies } from './http/httpTrustProxy';
import type { BasicStoreEntityMigrationStatus } from './types/store';
import type { BasicStoreSettings } from './types/settings';
import type { AuthContext } from './types/user';

// region Platform constants
const PLATFORM_LOCK_ID = 'platform_init_lock';
// endregion

export const checkFeatureFlags = () => {
  if (ENABLED_FEATURE_FLAGS.length > 0) {
    logApp.info(`[FEATURE-FLAG] Activated features still in development: ${ENABLED_FEATURE_FLAGS}`);
  }
};

export const checkTlsVerification = () => {
  if (!TLS_REJECT_UNAUTHORIZED) {
    logApp.warn('[OPENCTI] TLS certificate verification is disabled for the outgoing connections that do not set their own option (tls:reject_unauthorized=false). '
      + 'It will be enabled by default in an upcoming version: set TLS__REJECT_UNAUTHORIZED=true to opt in now.');
  }
};

export const checkGraphqlSecurity = () => {
  if (!GRAPHQL_SECURE_BY_DEFAULT) {
    logApp.warn('[OPENCTI] GraphQL secure defaults are disabled for the protections that do not set their own option (app:graphql:secure_by_default=false). '
      + 'They will be enabled by default in an upcoming version: set APP__GRAPHQL__SECURE_BY_DEFAULT=true to opt in now.');
  }
};

export const checkHttpSecurity = () => {
  try {
    checkTrustedProxies();
  } catch (trustedProxiesError) {
    logApp.error('[OPENCTI] Trusted proxies configuration is invalid', { cause: trustedProxiesError });
    throw trustedProxiesError;
  }
  if (!isHttpSecureByDefault()) {
    logApp.warn('[OPENCTI] HTTP secure defaults are disabled for the protections that do not set their own option (app:http:secure_by_default=false). '
      + 'They will be enabled by default in an upcoming version: set APP__HTTP__SECURE_BY_DEFAULT=true to opt in now.');
  }
  if (!isTrustOnlyListedProxies()) {
    logApp.warn('[OPENCTI] The client IP address, protocol and host (X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host) are accepted from every link-local and private address, '
      + 'not only from loopback and trust_proxy_addresses (app:http:trust_only_listed_proxies=false). '
      + 'Only loopback and trust_proxy_addresses will be trusted by default in an upcoming version: '
      + 'list your reverse proxies in TRUST_PROXY_ADDRESSES, then set APP__HTTP__TRUST_ONLY_LISTED_PROXIES=true to opt in now.');
  }
  if (isCrossOriginPublicStreamAllowed()) {
    logApp.warn('[OPENCTI] Any website can read the public live streams from the browser of its visitors (app:http:allow_cross_origin_public_streams=true), '
      + 'even when the platform is only reachable from an internal network. '
      + 'Other websites will not be allowed by default in an upcoming version: unless a page hosted on another website reads a public live stream, '
      + 'set APP__HTTP__ALLOW_CROSS_ORIGIN_PUBLIC_STREAMS=false to opt in now.');
  }
  const invalidMaxRedirects = getInvalidHttpMaxRedirects();
  if (invalidMaxRedirects !== undefined) {
    logApp.warn('[OPENCTI] Invalid value for app:http:max_redirects, it must be a non-negative integer: using the default instead.', {
      value: invalidMaxRedirects,
      default: getHttpMaxRedirects(),
    });
  }
};

export const checkAuthenticationSecurity = () => {
  if (!isAuthenticationSecureByDefault()) {
    logApp.warn('[OPENCTI] Authentication secure defaults are disabled (app:authentication:secure_by_default=false): '
      + 'while API Basic authentication is enabled, it is accepted for the accounts with two-factor authentication, without their second factor. '
      + 'It will be refused by default in an upcoming version: set APP__AUTHENTICATION__SECURE_BY_DEFAULT=true to opt in now.');
  }
};

const refreshMappingsAndIndices = async () => {
  await elUpdateIndicesMappings();
};

const initializeMigration = async (context: AuthContext) => {
  logApp.info('[INIT] Creating migration structure');
  const time = lastAvailableMigrationTime();
  const lastRun = `${time}-init`;
  const migrationStatus = { internal_id: uuidv4(), lastRun };
  await createEntity(context, SYSTEM_USER, migrationStatus, ENTITY_TYPE_MIGRATION_STATUS);
};

const isExistingPlatform = async (context: AuthContext) => {
  const migration = await loadEntity(context, SYSTEM_USER, [ENTITY_TYPE_MIGRATION_STATUS]);
  return migration !== undefined;
};

const isCompatiblePlatform = async (context: AuthContext) => {
  const migration = await loadEntity<BasicStoreEntityMigrationStatus>(context, SYSTEM_USER, [ENTITY_TYPE_MIGRATION_STATUS]);
  const currentVersion = migration && migration.platformVersion;
  // For old platform, version is not set yet, continue
  if (!currentVersion) return;
  // Runtime version must be >= of the stored runtime
  const runtimeVersion = semver.coerce(PLATFORM_VERSION);
  if (runtimeVersion && semver.lt(runtimeVersion, currentVersion)) {
    throw UnsupportedError('Your platform data are too recent to start on', { currentVersion, runtimeVersion });
  }
};

// With the password history rule off, no password history may stay behind
const cleanUpPasswordHistory = async (context: AuthContext) => {
  const settings = await loadEntity<BasicStoreSettings>(context, SYSTEM_USER, [ENTITY_TYPE_SETTINGS]);
  if (!settings) {
    return;
  }
  await cleanUpPasswordHistoryWhenDisabled(settings);
};

const platformInit = async (withMarkings = true) => {
  let lock;
  try {
    const lockOptions = process.env.HOT_RELOAD_WATCH === 'true' ? { retryCount: 30 } : {};
    lock = await lockResources([PLATFORM_LOCK_ID], lockOptions);
    const context = executionContext('platform_initialization');
    logApp.info('[INIT] Starting platform initialization');
    const alreadyExists = await isExistingPlatform(context);
    if (!alreadyExists) {
      logApp.info('[INIT] New platform detected, initialization...');
      await initializeInternalQueues();
      await initializeStreamStack();
      await initializeBucket();
      await initializeSchema();
      if (ES_IS_INIT_MIGRATION) {
        logApp.warn(`Templates and indices created with ${ES_INIT_MAPPING_MIGRATION} compatible mapping protection. `
          + 'This is only used to help indices reindex and migration. For retro option, please reindex, restart and then '
          + 'trigger a rollover to secure the new indices');
        process.exit(1);
      }
      await initializeMigration(context);
      await initializeData(context, withMarkings);
      await initializeAdminUser(context);
      await initDefaultNotifiers(context);
      await initFintelTemplates(context, SYSTEM_USER);
    } else {
      logApp.info('[INIT] Existing platform detected, initialization...');
      if (ES_IS_INIT_MIGRATION) {
        // noinspection ExceptionCaughtLocallyJS
        throw ConfigurationError('Internal option internal_init_mapping_migration is only available for new platform init');
      }
      await patchPlatformId(context);
      await refreshMappingsAndIndices();
      await initializeInternalQueues();
      await initializeStreamStack();
      await enforceQueuesConsistency(context, SYSTEM_USER);
      await isCompatiblePlatform(context);
      await initializeAdminUser(context);
      await applyMigration(context);
      await cleanUpPasswordHistory(context);
      await initCreateEntitySettings(context, SYSTEM_USER);
      await initManagerConfigurations(context, SYSTEM_USER);
      await initDecayRules(context, SYSTEM_USER);
    }
    // New and existing platforms: the built-in template of the local authentication lockout emails
    await initLockedUserEmailTemplate(context);
    await initExclusionListCache();

    // Authentication
    await initializeAuthenticationProviders(context);

    // parse schema metrics conf to throw error on start if bad configured
    loadEntityMetricsConfiguration();
  } catch (e) {
    if ((e as Error).name === TYPE_LOCK_ERROR) {
      const reason = 'Platform cant get the lock for initialization (can be due to other instance currently migrating/initializing)';
      throw LockTimeoutError({ participantIds: [PLATFORM_LOCK_ID] }, reason);
    } else {
      throw e;
    }
  } finally {
    if (lock) {
      await lock.unlock();
      logApp.info('[INIT] Platform initialization done');
    }
  }
  return true;
};

export default platformInit;
