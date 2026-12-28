import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, type MockInstance, vi } from 'vitest';
import bcrypt from 'bcryptjs';
import passport from 'passport';
import { v4 as uuid } from 'uuid';
import type Express from 'express';
import {
  ADMIN_USER,
  AMBER_GROUP,
  API_EMAIL,
  API_PASSWORD,
  getGroupIdByName,
  GREEN_DISINFORMATION_ANALYST_GROUP,
  PLATFORM_ADMIN_GROUP,
  testContext,
} from '../../../utils/testQuery';
import * as conf from '../../../../src/config/conf';
import * as cache from '../../../../src/database/cache';
import * as smtp from '../../../../src/database/smtp';
import * as lockNotification from '../../../../src/domain/local-auth-lockout-notification';
import { LOCKED_USER_EMAIL_TEMPLATE_INPUT } from '../../../../src/database/locked-user-email-template-input';
import * as userActionListener from '../../../../src/listener/UserActionListener';
import { getClientBase, localAuthLockoutKeys, redisRecordLocalAuthAttempt, redisReleaseLocalAuthAttempt, redisSetForgotPasswordOtp } from '../../../../src/database/redis';
import { patchAttribute } from '../../../../src/database/middleware';
import { resetCacheForEntity } from '../../../../src/database/cache';
import { getSettingsFromDatabase } from '../../../../src/domain/settings';
import { updateLocalAuth } from '../../../../src/domain/setting-auth';
import {
  addUser,
  addUserTokenByAdmin,
  authenticateUserByBasicAuth,
  authenticateUserFromRequest,
  getUserByEmail,
  login,
  otpUserLogin,
  sessionAuthenticateUser,
  sessionLogin,
  userDelete,
  userEditField,
} from '../../../../src/modules/user/user-domain';
import { verifyMfa } from '../../../../src/modules/auth/auth-domain';
import { AuthType, EnvStrategyType, PROVIDERS } from '../../../../src/modules/authenticationProvider/providers-configuration';
import * as providersConfiguration from '../../../../src/modules/authenticationProvider/providers-configuration';
import { TokenDuration } from '../../../../src/generated/graphql';
import { ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_SETTINGS } from '../../../../src/schema/internalObject';
import { buildActivityHistoryElements } from '../../../../src/manager/activityManager';
import { elIndexElements, elRawDeleteByQuery, elRawGet } from '../../../../src/database/engine';
import { INDEX_HISTORY, READ_INDEX_HISTORY } from '../../../../src/database/utils';
import { EVENT_ACTIVITY_VERSION } from '../../../../src/database/stream/stream-utils';
import { SYSTEM_USER } from '../../../../src/utils/access';
import type { ActivityStreamEvent, SseEvent } from '../../../../src/types/event';
import { ENTITY_TYPE_USER } from '../../../../src/modules/user/user-types';
import { hashSHA256 } from '../../../../src/utils/hash';
import { normalizeEmail } from '../../../../src/utils/email';
import { totp } from '../../../../src/utils/totp';
import type { BasicStoreSettings } from '../../../../src/types/settings';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

// Policy used by most tests: 3 attempts within a 60 min window, then the final action for 10 min.
// The failures before it are only counted, without any lock
const LOCK_MINUTES = 10;
const LOCK_SECONDS = LOCK_MINUTES * 60;
const LOCKOUT_POLICY = {
  local_auth_lockout_enabled: true,
  local_auth_lockout_max_attempts: 3,
  local_auth_lockout_admin_max_attempts: 3,
  local_auth_lockout_final_action: 'temporary',
  local_auth_lockout_window: 60,
  local_auth_lockout_duration: LOCK_MINUTES,
};
// A null value removes the stored value, so the default is returned again
const RESET_LOCKOUT_POLICY = {
  local_auth_lockout_enabled: null,
  local_auth_lockout_max_attempts: null,
  local_auth_lockout_admin_max_attempts: null,
  local_auth_lockout_final_action: null,
  local_auth_lockout_window: null,
  local_auth_lockout_duration: null,
};

const LOCKOUT_USER = { email: 'lockout-user@opencti.io', password: 'lockout-password' };
const INACTIVE_USER = { email: 'lockout-inactive@opencti.io', password: 'lockout-password' };
const EXPIRED_USER = { email: 'lockout-expired@opencti.io', password: 'lockout-password' };
const MFA_USER = { email: 'lockout-mfa@opencti.io', password: 'lockout-password' };
const EXTERNAL_USER = { email: 'lockout-external@opencti.io', password: 'lockout-password' };
// A user allowed to use Basic auth and API tokens
const API_USER = { email: 'lockout-api@opencti.io', password: 'lockout-password' };
// An administrative account: users and platform parameters management, through the platform admin group
const ADMIN_ACCOUNT = { email: 'lockout-admin@opencti.io', password: 'lockout-password' };
// Not an administrative account: only the labels management, through the disinformation analyst group
const LABEL_MANAGER = { email: 'lockout-label-manager@opencti.io', password: 'lockout-password' };
const SERVICE_ACCOUNT_EMAIL = 'lockout-service-account@opencti.io';
const UNKNOWN_EMAIL = 'lockout-unknown@opencti.io';
const WRONG_PASSWORD = 'wrong-password';
const ALL_EMAILS = [
  LOCKOUT_USER.email, INACTIVE_USER.email, EXPIRED_USER.email, MFA_USER.email, EXTERNAL_USER.email, API_USER.email, ADMIN_ACCOUNT.email,
  LABEL_MANAGER.email, SERVICE_ACCOUNT_EMAIL, UNKNOWN_EMAIL, API_EMAIL,
];

// region helpers
const keysOf = (email: string) => localAuthLockoutKeys(hashSHA256(normalizeEmail(email)));
const resetLockout = (email: string) => {
  const keys = keysOf(email);
  return getClientBase().del(keys.failures, keys.lock, keys.emailed);
};
// Redis TTLs cannot be faked, so expirations are simulated by deleting the keys.
// The failures expire with the temporary lock, with or without a window, so that the count starts over once the lock is lifted.
// The cooldown of the lock email outlives the lock
const expireLock = (email: string) => {
  const keys = keysOf(email);
  return getClientBase().del(keys.failures, keys.lock);
};
const expireWindow = (email: string) => getClientBase().del(keysOf(email).failures);
const lockRemainingMs = (email: string) => getClientBase().pttl(keysOf(email).lock);
const failuresOf = async (email: string) => Number(await getClientBase().hget(keysOf(email).failures, 'count') ?? 0);
// Shortens a key TTL, so that a TTL reset to the full window can be told apart from the original one
const SHORT_TTL_MS = 30000;
const shortenTtl = (key: string) => getClientBase().pexpire(key, SHORT_TTL_MS);
const expectTtlNotExtended = async (key: string) => {
  const remainingMs = await getClientBase().pttl(key);
  // pttl returns a negative value when the key does not exist or has no TTL
  expect(remainingMs).toBeGreaterThan(0);
  expect(remainingMs).toBeLessThanOrEqual(SHORT_TTL_MS);
};

const setLockoutPolicy = async (policy: Record<string, boolean | number | string | null>) => {
  const settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
  await updateLocalAuth(testContext, ADMIN_USER, settings.id, { enabled: true, ...policy } as Parameters<typeof updateLocalAuth>[3]);
  resetCacheForEntity(ENTITY_TYPE_SETTINGS);
};

const expectBadCredentials = async (promise: Promise<unknown>) => {
  const error = await promise.then(() => undefined, (e) => e);
  expect(error).toBeDefined();
  expect(error.extensions?.code).toEqual('AUTH_FAILURE');
  expect(error.extensions?.data?.lock).toBeUndefined();
};
const expectLocked = async (promise: Promise<unknown>, remainingSeconds = LOCK_SECONDS) => {
  await expect(promise).rejects.toMatchObject({
    extensions: { code: 'AUTH_FAILURE', data: { lock: 'temporary', remaining_seconds: remainingSeconds } },
  });
};
const expectPermanentlyLocked = async (promise: Promise<unknown>) => {
  await expect(promise).rejects.toMatchObject({
    message: conf.ACCOUNT_STATUSES.Locked,
    extensions: { code: 'AUTH_FAILURE', data: { lock: 'permanent' } },
  });
};
// Below the max attempts, a failure is only counted: the usual error, without any lock
const failLogin = async (email: string, times: number) => {
  for (let i = 0; i < times; i += 1) {
    await expectBadCredentials(login(email, WRONG_PASSWORD));
  }
};
// Reaches the max attempts of the test policy (3), which applies the final action
const reachMaxAttempts = async (email: string) => {
  await failLogin(email, 2);
  const error = await login(email, WRONG_PASSWORD).then(() => undefined, (e) => e);
  expect(error?.extensions?.data?.lock).toBeDefined();
};
const accountStatusOf = async (email: string) => (await getUserByEmail(email))?.account_status;

const buildRequest = (headers: Record<string, string> = {}) => ({
  ip: '127.0.0.1',
  headers: { 'x-forwarded-for': '127.0.0.1', ...headers },
  header: (_: string) => undefined,
  session: {
    regenerate: (callback: (err: unknown) => void) => callback(null),
    save: () => {},
  },
}) as unknown as Express.Request;
const buildApiRequest = (headers: Record<string, string> = {}, session?: { user: { id: string } }) => (
  { ...buildRequest(headers), session } as unknown as Parameters<typeof authenticateUserFromRequest>[1]
);
const buildSessionContext = () => ({
  otp_mandatory: false,
  req: buildRequest(),
  source: '',
  user: undefined,
  user_inside_platform_organization: false,
}) as AuthContext;
// A full login through the login form: login() alone counts the attempt, only an accepted login clears the lockout
const sessionLoginAs = (email: string, password: string) => sessionLogin(buildSessionContext(), { email, password });
// Settings from the cache with the IP whitelist enabled, the test requests coming from another IP
const enableIpWhitelist = (exclusionIds: string[] = []) => {
  const getEntityFromCache = cache.getEntityFromCache;
  vi.spyOn(cache, 'getEntityFromCache').mockImplementation(async (context, user, type) => {
    const entity = await getEntityFromCache(context, user, type);
    return type === ENTITY_TYPE_SETTINGS
      ? { ...entity, platform_ip_whitelist_enabled: true, platform_ip_whitelist: ['10.10.10.10'], platform_ip_whitelist_exclusion_ids: exclusionIds }
      : entity;
  });
};
const IP_NOT_ALLOWED = 'Your IP address is not allowed to access this platform';
// endregion

describe('Local authentication lockout', () => {
  const createdUserIds: string[] = [];
  let lockoutUserId: string;
  let mfaUserId: string;
  let mfaSecret: string;
  let apiUserId: string;
  let apiUserToken: string;
  let sendEmails: MockInstance<typeof lockNotification.sendLocalAuthLockEmails>;

  beforeAll(async () => {
    for (const { email, password } of [LOCKOUT_USER, INACTIVE_USER, EXPIRED_USER, MFA_USER]) {
      const user = await addUser(testContext, ADMIN_USER, { user_email: email, name: email, password });
      createdUserIds.push(user.id);
    }
    [lockoutUserId, , , mfaUserId] = createdUserIds;
    const externalUser = await addUser(testContext, ADMIN_USER, { user_email: EXTERNAL_USER.email, name: EXTERNAL_USER.email, password: EXTERNAL_USER.password, external: true });
    const serviceAccount = await addUser(testContext, ADMIN_USER, { user_email: SERVICE_ACCOUNT_EMAIL, name: SERVICE_ACCOUNT_EMAIL, user_service_account: true });
    const amberGroupId = await getGroupIdByName(AMBER_GROUP.name);
    const apiUser = await addUser(testContext, ADMIN_USER, { user_email: API_USER.email, name: API_USER.email, password: API_USER.password, groups: [amberGroupId] });
    apiUserId = apiUser.id;
    const { plaintext_token } = await addUserTokenByAdmin(testContext, ADMIN_USER, apiUserId, { name: 'lockout-api', duration: TokenDuration.Days_30 });
    apiUserToken = plaintext_token;
    const platformAdminGroupId = await getGroupIdByName(PLATFORM_ADMIN_GROUP.name);
    const adminAccount = await addUser(testContext, ADMIN_USER, {
      user_email: ADMIN_ACCOUNT.email, name: ADMIN_ACCOUNT.email, password: ADMIN_ACCOUNT.password, groups: [platformAdminGroupId],
    });
    const labelManagerGroupId = await getGroupIdByName(GREEN_DISINFORMATION_ANALYST_GROUP.name);
    const labelManager = await addUser(testContext, ADMIN_USER, {
      user_email: LABEL_MANAGER.email, name: LABEL_MANAGER.email, password: LABEL_MANAGER.password, groups: [labelManagerGroupId],
    });
    createdUserIds.push(externalUser.id, serviceAccount.id, apiUserId, adminAccount.id, labelManager.id);
    await userEditField(testContext, ADMIN_USER, createdUserIds[1], [{ key: 'account_status', value: ['Inactive'] }]);
    await userEditField(testContext, ADMIN_USER, createdUserIds[2], [{ key: 'account_lock_after_date', value: ['2020-01-01T00:00:00.000Z'] }]);
    mfaSecret = totp.generateSecret();
    await patchAttribute(testContext, ADMIN_USER, mfaUserId, ENTITY_TYPE_USER, { otp_activated: true, otp_secret: mfaSecret });
    resetCacheForEntity(ENTITY_TYPE_USER);
  });

  beforeEach(async () => {
    await setLockoutPolicy(LOCKOUT_POLICY);
    // Each lock of an existing account emails the administrators: recorded instead of being sent
    vi.spyOn(smtp, 'sendMail').mockResolvedValue(undefined);
    sendEmails = vi.spyOn(lockNotification, 'sendLocalAuthLockEmails');
  });

  afterEach(async () => {
    // The emails of a lock are sent in the background: waits for them before restoring the mocks,
    // so that none reaches the real SMTP sender nor the SMTP spy of the next test
    await Promise.allSettled(sendEmails.mock.results.map(({ value }) => value));
    vi.restoreAllMocks();
    await Promise.all(ALL_EMAILS.map(resetLockout));
  });

  afterAll(async () => {
    await setLockoutPolicy(RESET_LOCKOUT_POLICY);
    for (const userId of createdUserIds) {
      await userDelete(testContext, ADMIN_USER, userId);
    }
  });

  describe('Activation', () => {
    it('should not lock when the lockout is disabled in the settings', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_enabled: false });
      for (let i = 0; i < 5; i += 1) {
        await expectBadCredentials(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      }
      const user = await login(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(user.user_email).toEqual(LOCKOUT_USER.email);
    });
  });

  describe('Below the max attempts', () => {
    it('should only count the failures, without any lock', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(2);
      expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(0);
      const user = await login(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(user.user_email).toEqual(LOCKOUT_USER.email);
    });

    it('should count an unknown email exactly like a real account', async () => {
      await failLogin(UNKNOWN_EMAIL, 2);
      await expectLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
      await expectLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
    });

    it('should share the counter between email case variants', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email.toUpperCase(), WRONG_PASSWORD));
    });

    it('should not lift the lock of a concurrent failure when a right password is released', async () => {
      const emailHash = hashSHA256(normalizeEmail(UNKNOWN_EMAIL));
      const timings = { maxAttempts: 2, windowMs: 3600 * 1000, finalLockMs: LOCK_SECONDS * 1000, finalAction: 'temporary' as const };
      // A right password is counted, then a concurrent failure reaches the max attempts and locks
      const { windowId } = await redisRecordLocalAuthAttempt(emailHash, timings, 'right-password');
      const failure = await redisRecordLocalAuthAttempt(emailHash, timings, 'failure');
      expect(failure.isFinal).toBe(true);
      expect(failure.windowId).toEqual(windowId);
      // Releasing the right password undoes its own attempt only
      await redisReleaseLocalAuthAttempt(emailHash, { attemptToken: 'right-password', windowId });
      expect(await getClientBase().exists(keysOf(UNKNOWN_EMAIL).lock)).toEqual(1);
      expect(await failuresOf(UNKNOWN_EMAIL)).toEqual(1);
      // The attempt that set the lock lifts it
      await redisReleaseLocalAuthAttempt(emailHash, { attemptToken: 'failure', windowId });
      expect(await getClientBase().exists(keysOf(UNKNOWN_EMAIL).lock)).toEqual(0);
    });

    it('should not erase a failure of a later window when a right password is released', async () => {
      const emailHash = hashSHA256(normalizeEmail(UNKNOWN_EMAIL));
      const timings = { maxAttempts: 3, windowMs: 3600 * 1000, finalLockMs: LOCK_SECONDS * 1000, finalAction: 'temporary' as const };
      // A right password is counted, then its window expires (or is cleared) before it is released
      const rightPassword = await redisRecordLocalAuthAttempt(emailHash, timings, 'right-password');
      await expireWindow(UNKNOWN_EMAIL);
      // A concurrent failure starts a new window
      const failure = await redisRecordLocalAuthAttempt(emailHash, timings, 'failure');
      expect(failure.windowId).not.toEqual(rightPassword.windowId);
      // Releasing the right password must not erase the failure of the new window
      await redisReleaseLocalAuthAttempt(emailHash, { attemptToken: 'right-password', windowId: rightPassword.windowId });
      expect(await failuresOf(UNKNOWN_EMAIL)).toEqual(1);
    });

    it('should check no more passwords than the max attempts under concurrent attempts', async () => {
      const compareSpy = vi.spyOn(bcrypt, 'compareSync');
      const attempts = Array.from({ length: 20 }, () => login(LOCKOUT_USER.email, WRONG_PASSWORD).catch((e) => e));
      const errors = await Promise.all(attempts);
      expect(compareSpy).toHaveBeenCalledTimes(3);
      expect(errors.filter((e) => e.extensions?.data?.lock === undefined)).toHaveLength(2);
      expect(errors.filter((e) => e.extensions?.data?.lock === 'temporary')).toHaveLength(18);
    });
  });

  describe('Final action: temporary', () => {
    it('should lock for the lockout duration once the max attempts are reached, without changing the account status', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      await expectLocked(login(LOCKOUT_USER.email, LOCKOUT_USER.password));
      expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Active');
    });

    it('should lock for the lockout duration whatever the window', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_window: 5, local_auth_lockout_duration: 120 });
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD), 7200);
    });

    it('should reject the correct password during the lock without checking it', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      const compareSpy = vi.spyOn(bcrypt, 'compareSync');
      await expectLocked(login(LOCKOUT_USER.email, LOCKOUT_USER.password));
      expect(compareSpy).not.toHaveBeenCalled();
    });

    it('should neither count the attempts nor extend the lock during the lock', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      const failuresBefore = await failuresOf(LOCKOUT_USER.email);
      const remainingBefore = await lockRemainingMs(LOCKOUT_USER.email);
      for (let i = 0; i < 5; i += 1) {
        await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      }
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(failuresBefore);
      expect(await lockRemainingMs(LOCKOUT_USER.email)).toBeLessThanOrEqual(remainingBefore);
    });

    it('should forget the failures when the lock is over', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      // The failures expire with the lock, not with the 60 min window
      const failuresRemainingMs = await getClientBase().pttl(keysOf(LOCKOUT_USER.email).failures);
      expect(failuresRemainingMs).toBeGreaterThan(0);
      expect(failuresRemainingMs).toBeLessThanOrEqual(LOCK_SECONDS * 1000);
      await expireLock(LOCKOUT_USER.email);
      await failLogin(LOCKOUT_USER.email, 2);
    });

    it('should allow the login again once the lock is over', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await expireLock(LOCKOUT_USER.email);
      const user = await login(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(user.user_email).toEqual(LOCKOUT_USER.email);
    });

    it('should return the lock error through sessionLogin', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await expectLocked(sessionLoginAs(LOCKOUT_USER.email, LOCKOUT_USER.password));
    });
  });

  // The window is fixed: it starts on the first failure and is never extended
  describe('Failure window', () => {
    it('should start the counter again from zero when the window has expired', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      await expireWindow(LOCKOUT_USER.email);
      await failLogin(LOCKOUT_USER.email, 2);
    });

    it('should not extend the window on the next failures', async () => {
      const { failures } = keysOf(LOCKOUT_USER.email);
      await failLogin(LOCKOUT_USER.email, 1);
      await shortenTtl(failures);
      await failLogin(LOCKOUT_USER.email, 1);
      await expectTtlNotExtended(failures);
    });

    it('should never forget the failures with a window of 0', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_window: 0 });
      await failLogin(LOCKOUT_USER.email, 2);
      // -1: the key exists without any TTL
      expect(await getClientBase().pttl(keysOf(LOCKOUT_USER.email).failures)).toEqual(-1);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
    });

    it('should give the attempts back once the temporary lock is over, with a window of 0', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_window: 0 });
      await reachMaxAttempts(LOCKOUT_USER.email);
      // The temporary lock gives the failures its own TTL, even without a window
      const failuresRemainingMs = await getClientBase().pttl(keysOf(LOCKOUT_USER.email).failures);
      expect(failuresRemainingMs).toBeGreaterThan(0);
      expect(failuresRemainingMs).toBeLessThanOrEqual(LOCK_SECONDS * 1000);
      await expireLock(LOCKOUT_USER.email);
      // All the max attempts again, not a lock on the next failure
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
    });

    it('should still forget the failures of an unknown email after a day, with a window of 0', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_window: 0 });
      await failLogin(UNKNOWN_EMAIL, 1);
      const remainingMs = await getClientBase().pttl(keysOf(UNKNOWN_EMAIL).failures);
      expect(remainingMs).toBeGreaterThan(0);
      expect(remainingMs).toBeLessThanOrEqual(24 * 3600 * 1000);
    });
  });

  describe('Final action: permanent', () => {
    beforeEach(async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
    });

    afterEach(async () => {
      if (await accountStatusOf(LOCKOUT_USER.email) !== 'Active') {
        await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
      }
    });

    it('should set the account to Locked once the max attempts are reached', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Active');
      await expectPermanentlyLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Locked');
    });

    it('should reject the correct password without checking it', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      const compareSpy = vi.spyOn(bcrypt, 'compareSync');
      await expectPermanentlyLocked(login(LOCKOUT_USER.email, LOCKOUT_USER.password));
      expect(compareSpy).not.toHaveBeenCalled();
    });

    it('should stay locked when the lock is over', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await expireLock(LOCKOUT_USER.email);
      await expect(login(LOCKOUT_USER.email, LOCKOUT_USER.password)).rejects.toBeDefined();
      expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Locked');
    });

    it('should reject the API tokens of a locked account', async () => {
      await reachMaxAttempts(API_USER.email);
      try {
        const tokenUser = await authenticateUserFromRequest(testContext, buildApiRequest({ authorization: `Bearer ${apiUserToken}` }));
        expect(tokenUser).toBeUndefined();
      } finally {
        await userEditField(testContext, ADMIN_USER, apiUserId, [{ key: 'account_status', value: ['Active'] }]);
      }
    });

    it('should unlock the account when an administrator sets it back to Active', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
      const user = await login(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(user.user_email).toEqual(LOCKOUT_USER.email);
    });

    it('should report a permanent lock on an unknown email exactly like on a real account', async () => {
      await failLogin(UNKNOWN_EMAIL, 2);
      await expectPermanentlyLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
      await expectPermanentlyLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
    });

    it('should keep the permanent lock of an existing account until an administrator unlocks it', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      // -1: the lock never expires, so that no new attempt is ever given
      expect(await lockRemainingMs(LOCKOUT_USER.email)).toEqual(-1);
      await expectPermanentlyLocked(login(LOCKOUT_USER.email, LOCKOUT_USER.password));
    });

    it('should forget the permanent lock of an unknown email after a day', async () => {
      await reachMaxAttempts(UNKNOWN_EMAIL);
      const remainingMs = await lockRemainingMs(UNKNOWN_EMAIL);
      expect(remainingMs).toBeGreaterThan(0);
      expect(remainingMs).toBeLessThanOrEqual(24 * 3600 * 1000);
    });

    it('should keep the permanent lock of an external user until a login with another provider', async () => {
      const externalUser = await getUserByEmail(EXTERNAL_USER.email);
      await reachMaxAttempts(EXTERNAL_USER.email);
      expect(await lockRemainingMs(EXTERNAL_USER.email)).toEqual(-1);
      // The SSO login is never blocked, and clears the lock
      await sessionAuthenticateUser(testContext, buildRequest(), { id: externalUser!.id, internal_id: externalUser!.internal_id }, 'oidc');
      expect(await getClientBase().exists(keysOf(EXTERNAL_USER.email).lock)).toEqual(0);
    });

    it.each([
      ['a service account', SERVICE_ACCOUNT_EMAIL],
      ['an external user', EXTERNAL_USER.email],
    ])('should never set %s to Locked, with the same messages', async (_, email) => {
      await failLogin(email, 2);
      await expectPermanentlyLocked(login(email, WRONG_PASSWORD));
      expect(await accountStatusOf(email)).toEqual('Active');
    });
  });

  describe('Successful login', () => {
    it('should reset the failure counter', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      await sessionLoginAs(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
    });

    it('should reset the lockout on an SSO login', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      // OIDC, SAML, certificate and headers logins all end with a session login
      await sessionAuthenticateUser(testContext, buildRequest(), { id: lockoutUserId, internal_id: lockoutUserId }, 'oidc');
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
    });

    it('should reset the lockout when an administrator sets the account back to Active', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
      const user = await login(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(user.user_email).toEqual(LOCKOUT_USER.email);
    });

    it('should not count the attempts from an IP that the IP whitelist blocks', async () => {
      enableIpWhitelist();
      const compareSpy = vi.spyOn(bcrypt, 'compareSync');
      await expect(sessionLoginAs(LOCKOUT_USER.email, WRONG_PASSWORD)).rejects.toThrow(IP_NOT_ALLOWED);
      await expect(sessionLoginAs(UNKNOWN_EMAIL, WRONG_PASSWORD)).rejects.toThrow(IP_NOT_ALLOWED);
      await expect(authenticateUserByBasicAuth(testContext, buildRequest(), { username: API_USER.email, password: WRONG_PASSWORD })).rejects.toThrow(IP_NOT_ALLOWED);
      expect(compareSpy).not.toHaveBeenCalled();
      for (const email of [LOCKOUT_USER.email, UNKNOWN_EMAIL, API_USER.email]) {
        expect(await failuresOf(email)).toEqual(0);
      }
    });

    it('should count the attempts of a user excluded from the IP whitelist', async () => {
      enableIpWhitelist([lockoutUserId]);
      await expectBadCredentials(login(LOCKOUT_USER.email, WRONG_PASSWORD, '127.0.0.1'));
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(1);
      await expect(login(API_USER.email, WRONG_PASSWORD, '127.0.0.1')).rejects.toThrow(IP_NOT_ALLOWED);
    });

    it('should reset the lockout on a login accepted while the lockout is disabled', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_enabled: false });
      await sessionLoginAs(LOCKOUT_USER.email, LOCKOUT_USER.password);
      // Enabling the lockout again does not bring back the previous failures
      await setLockoutPolicy(LOCKOUT_POLICY);
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
    });

    it('should forget the failures of the previous email when it changes', async () => {
      const renamedEmail = 'lockout-renamed@opencti.io';
      await failLogin(LOCKOUT_USER.email, 2);
      try {
        await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'user_email', value: [renamedEmail] }]);
        expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
      } finally {
        await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'user_email', value: [LOCKOUT_USER.email] }]);
      }
    });
  });

  // With the local auth disabled, the login form cannot log in with a password: its attempts must not lock
  // an account that logs in with another provider. Basic auth still checks the password, so it is still counted
  describe('Local auth disabled', () => {
    beforeEach(async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      const settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
      await updateLocalAuth(testContext, ADMIN_USER, settings.id, { enabled: false });
      resetCacheForEntity(ENTITY_TYPE_SETTINGS);
    });

    it('should neither count nor lock the login form attempts', async () => {
      for (let i = 0; i < 5; i += 1) {
        await expectBadCredentials(sessionLoginAs(LOCKOUT_USER.email, WRONG_PASSWORD));
      }
      await expectBadCredentials(sessionLoginAs(LOCKOUT_USER.email, LOCKOUT_USER.password));
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
      expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Active');
    });

    it('should still count the Basic auth failures', async () => {
      await expectBadCredentials(authenticateUserByBasicAuth(testContext, buildRequest(), { username: API_USER.email, password: WRONG_PASSWORD }));
      expect(await failuresOf(API_USER.email)).toEqual(1);
    });
  });

  describe('Inactive, expired and service accounts', () => {
    it.each([
      ['inactive', INACTIVE_USER.email, INACTIVE_USER.password],
      ['expired', EXPIRED_USER.email, EXPIRED_USER.password],
      ['service', SERVICE_ACCOUNT_EMAIL, 'any-password'],
    ])('should not check the password of an %s account, and count the attempt', async (_, email, password) => {
      const compareSpy = vi.spyOn(bcrypt, 'compareSync');
      await expectBadCredentials(login(email, password));
      expect(compareSpy).not.toHaveBeenCalled();
      expect(await failuresOf(email)).toEqual(1);
    });
  });

  // NIST SP 800-53 AC-7: administrative accounts reach the final action sooner than the other users
  describe('Administrative accounts', () => {
    beforeEach(async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_max_attempts: 5, local_auth_lockout_admin_max_attempts: 2 });
    });

    it('should apply the administrators threshold to an account that manages the users and the platform parameters', async () => {
      await failLogin(ADMIN_ACCOUNT.email, 1);
      await expectLocked(login(ADMIN_ACCOUNT.email, WRONG_PASSWORD));
    });

    it('should apply the users threshold to the other accounts', async () => {
      await failLogin(LOCKOUT_USER.email, 4);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
    });

    it('should apply the users threshold to an account that only manages the labels', async () => {
      await failLogin(LABEL_MANAGER.email, 4);
      await expectLocked(login(LABEL_MANAGER.email, WRONG_PASSWORD));
    });

    it('should apply the users threshold to an unknown email', async () => {
      await failLogin(UNKNOWN_EMAIL, 4);
      await expectLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
    });

    it('should apply the administrators threshold to the failed MFA codes', async () => {
      const secret = totp.generateSecret();
      const adminAccount = await getUserByEmail(ADMIN_ACCOUNT.email);
      const mfaAdmin = { id: adminAccount?.id, user_email: ADMIN_ACCOUNT.email, otp_activated: true, otp_secret: secret } as AuthUser;
      const code = await totp.generate({ secret });
      const wrongCode = `${code.slice(0, 5)}${(Number(code[5]) + 1) % 10}`;
      const otpLogin = () => otpUserLogin({ session: { user: {}, save: () => {}, session_provider: 'local' } }, mfaAdmin, { code: wrongCode });
      await expectBadCredentials(otpLogin());
      await expectLocked(otpLogin());
    });
  });

  // The built-in admin is a break-glass account, used to unlock the other administrators
  describe('Built-in admin', () => {
    it('should never lock the built-in admin', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      for (let i = 0; i < 5; i += 1) {
        await expectBadCredentials(login(API_EMAIL, WRONG_PASSWORD));
      }
      const user = await login(API_EMAIL, API_PASSWORD);
      expect(user.id).toEqual(ADMIN_USER.id);
      expect(await accountStatusOf(API_EMAIL)).toEqual('Active');
      expect(await getClientBase().exists(keysOf(API_EMAIL).failures, keysOf(API_EMAIL).lock)).toEqual(0);
    });

    it('should never count the failed MFA codes of the built-in admin', async () => {
      const secret = totp.generateSecret();
      const admin = { id: ADMIN_USER.id, user_email: API_EMAIL, otp_activated: true, otp_secret: secret } as AuthUser;
      const code = await totp.generate({ secret });
      const wrongCode = `${code.slice(0, 5)}${(Number(code[5]) + 1) % 10}`;
      for (let i = 0; i < 5; i += 1) {
        await expectBadCredentials(otpUserLogin({ session: { user: {}, save: () => {} } }, admin, { code: wrongCode }));
      }
      expect(await getClientBase().exists(keysOf(API_EMAIL).failures, keysOf(API_EMAIL).lock)).toEqual(0);
    });
  });

  describe('API access', () => {
    it('should count Basic auth failures and reject a locked account in Basic auth', async () => {
      const basicAuth = (password: string) => authenticateUserByBasicAuth(testContext, buildRequest(), { username: LOCKOUT_USER.email, password });
      await expectBadCredentials(basicAuth(WRONG_PASSWORD));
      await expectBadCredentials(basicAuth(WRONG_PASSWORD));
      await expectLocked(basicAuth(WRONG_PASSWORD));
      await expectLocked(basicAuth(LOCKOUT_USER.password));
    });

    it('should not count a right password without the Basic auth capability', async () => {
      await failLogin(LOCKOUT_USER.email, 1);
      await expect(authenticateUserByBasicAuth(testContext, buildRequest(), { username: LOCKOUT_USER.email, password: LOCKOUT_USER.password }))
        .rejects.toThrow('You are not allowed to use API basic auth');
      expect(await failuresOf(LOCKOUT_USER.email)).toEqual(1);
    });

    it('should reset the failure counter on a successful Basic auth', async () => {
      await failLogin(API_USER.email, 2);
      const user = await authenticateUserByBasicAuth(testContext, buildRequest(), { username: API_USER.email, password: API_USER.password });
      expect(user.id).toEqual(apiUserId);
      expect(await failuresOf(API_USER.email)).toEqual(0);
    });

    it('should keep API tokens and open sessions working during a temporary lock', async () => {
      const basicHeader = `Basic ${Buffer.from(`${API_USER.email}:${API_USER.password}`).toString('base64')}`;
      // Sanity check: Basic auth works before the lock
      const beforeLock = await authenticateUserFromRequest(testContext, buildApiRequest({ authorization: basicHeader }));
      expect(beforeLock?.id).toEqual(apiUserId);
      // Lock the user
      await reachMaxAttempts(API_USER.email);
      // Basic auth is blocked
      const basicUser = await authenticateUserFromRequest(testContext, buildApiRequest({ authorization: basicHeader }));
      expect(basicUser).toBeUndefined();
      // Bearer API token still works
      const tokenUser = await authenticateUserFromRequest(testContext, buildApiRequest({ authorization: `Bearer ${apiUserToken}` }));
      expect(tokenUser?.id).toEqual(apiUserId);
      // Open session still works
      const sessionUser = await authenticateUserFromRequest(testContext, buildApiRequest({}, { user: { id: apiUserId } }));
      expect(sessionUser?.id).toEqual(apiUserId);
    });
  });

  // Failed MFA codes count like failed passwords, so that the second factor cannot be brute-forced
  describe('MFA', () => {
    const mfaUser = () => ({ id: mfaUserId, user_email: MFA_USER.email, otp_activated: true, otp_secret: mfaSecret }) as AuthUser;
    // The session of a local password login, waiting for its MFA code
    const otpLogin = (code: string, provider = 'local') => otpUserLogin({ session: { user: {}, save: () => {}, session_provider: provider } }, mfaUser(), { code });
    const validCode = () => totp.generate({ secret: mfaSecret });
    // Any other 6 digits code than the valid one
    const wrongCode = async () => {
      const code = await validCode();
      return `${code.slice(0, 5)}${(Number(code[5]) + 1) % 10}`;
    };

    // A code is valid for its 30 seconds step only, without any tolerance: a code generated at the end of a step
    // would be checked in the next one, and rejected. Each test takes far less than 3 seconds, so it starts in the next step
    // when the current one is about to end, before any lock: waiting during a lock would change its remaining time
    const TOTP_STEP_MS = 30 * 1000;
    beforeEach(async () => {
      const remainingMs = TOTP_STEP_MS - (Date.now() % TOTP_STEP_MS);
      if (remainingMs < 3000) {
        await new Promise((resolve) => {
          setTimeout(resolve, remainingMs);
        });
      }
    });

    it('should count a failed MFA code like a failed password', async () => {
      await expectBadCredentials(otpLogin(await wrongCode()));
      await failLogin(MFA_USER.email, 1);
      await expectLocked(login(MFA_USER.email, WRONG_PASSWORD));
    });

    it('should reject a valid MFA code during a lock', async () => {
      await expectBadCredentials(otpLogin(await wrongCode()));
      await expectBadCredentials(otpLogin(await wrongCode()));
      await expectLocked(otpLogin(await wrongCode()));
      await expectLocked(otpLogin(await validCode()));
    });

    it('should never block a valid MFA code after another provider, but count the failed ones', async () => {
      await reachMaxAttempts(MFA_USER.email);
      // LDAP and SSO logins are never blocked by the local lock, their MFA code neither
      expect(await otpLogin(await validCode(), 'oidc')).toBe(true);
      expect(await failuresOf(MFA_USER.email)).toEqual(0);
      await expectBadCredentials(otpLogin(await wrongCode(), 'oidc'));
      expect(await failuresOf(MFA_USER.email)).toEqual(1);
    });

    it('should reset the counter after a valid MFA code', async () => {
      await expectBadCredentials(otpLogin(await wrongCode()));
      await expectBadCredentials(otpLogin(await wrongCode()));
      expect(await otpLogin(await validCode())).toBe(true);
      expect(await failuresOf(MFA_USER.email)).toEqual(0);
    });

    it('should not reset the counter on a right password alone', async () => {
      await expectBadCredentials(otpLogin(await wrongCode()));
      // The right password undoes its own attempt, but keeps the failure of the MFA code
      await sessionLoginAs(MFA_USER.email, MFA_USER.password);
      expect(await failuresOf(MFA_USER.email)).toEqual(1);
      await expectBadCredentials(otpLogin(await wrongCode()));
      await expectLocked(otpLogin(await wrongCode()));
    });

    it('should lift the lock of a right password reaching the max attempts, but keep the failures', async () => {
      await expectBadCredentials(otpLogin(await wrongCode()));
      await expectBadCredentials(otpLogin(await wrongCode()));
      // The third attempt reaches the max attempts, but its password is right: it waits for its MFA code
      await sessionLoginAs(MFA_USER.email, MFA_USER.password);
      expect(await getClientBase().exists(keysOf(MFA_USER.email).lock)).toEqual(0);
      expect(await failuresOf(MFA_USER.email)).toEqual(2);
      await expectLocked(otpLogin(await wrongCode()));
    });

    it('should set the account to Locked with the permanent final action', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      try {
        await expectBadCredentials(otpLogin(await wrongCode()));
        await expectBadCredentials(otpLogin(await wrongCode()));
        await expectPermanentlyLocked(otpLogin(await wrongCode()));
        expect(await accountStatusOf(MFA_USER.email)).toEqual('Locked');
      } finally {
        await userEditField(testContext, ADMIN_USER, mfaUserId, [{ key: 'account_status', value: ['Active'] }]);
      }
    });

    it('should count a failed MFA code in the forgotten password flow', async () => {
      const transactionId = uuid();
      await redisSetForgotPasswordOtp(transactionId, { email: MFA_USER.email, hashedOtp: bcrypt.hashSync('12345678'), mfa_activated: true, mfa_validated: false, userId: mfaUserId });
      await expectBadCredentials(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      await expectBadCredentials(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      await expectLocked(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      await expectLocked(verifyMfa(testContext, { transactionId, code: await validCode() }));
      await expireLock(MFA_USER.email);
      expect(await verifyMfa(testContext, { transactionId, code: await validCode() })).toBe(true);
    });

    it('should reset the counter after a valid MFA code while the lockout is disabled', async () => {
      await expectBadCredentials(otpLogin(await wrongCode()));
      await expectBadCredentials(otpLogin(await wrongCode()));
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_enabled: false });
      expect(await otpLogin(await validCode())).toBe(true);
      // Enabling the lockout again does not bring back the previous failures
      await setLockoutPolicy(LOCKOUT_POLICY);
      expect(await failuresOf(MFA_USER.email)).toEqual(0);
    });

    it('should reset the counter after a valid MFA code in the forgotten password flow while the lockout is disabled', async () => {
      const transactionId = uuid();
      await redisSetForgotPasswordOtp(transactionId, { email: MFA_USER.email, hashedOtp: bcrypt.hashSync('12345678'), mfa_activated: true, mfa_validated: false, userId: mfaUserId });
      await expectBadCredentials(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_enabled: false });
      expect(await verifyMfa(testContext, { transactionId, code: await validCode() })).toBe(true);
      await setLockoutPolicy(LOCKOUT_POLICY);
      expect(await failuresOf(MFA_USER.email)).toEqual(0);
    });
  });

  describe('LDAP and other form providers', () => {
    const FAKE_LDAP = 'fake_ldap_lockout';
    // A password that the fake LDAP rejects only once slowLdapAnswer resolves, as a slow LDAP would
    const SLOW_WRONG_PASSWORD = 'slow-wrong-password';
    let slowLdapAnswer: Promise<void>;

    beforeEach(() => {
      slowLdapAnswer = Promise.resolve();
      // Form provider that validates the lockout and MFA users whatever the password
      class FakeLdapStrategy extends passport.Strategy {
        name = FAKE_LDAP;

        authenticate(req: Express.Request) {
          const { username, password } = (req as unknown as { body: { username: string; password: string } }).body;
          if (password === SLOW_WRONG_PASSWORD) {
            void slowLdapAnswer.then(() => this.fail());
            return;
          }
          const ldapUserIds: Record<string, string> = { [LOCKOUT_USER.email]: lockoutUserId, [MFA_USER.email]: mfaUserId };
          const userId = ldapUserIds[normalizeEmail(username)];
          if (!userId) {
            this.fail();
            return;
          }
          this.success({ id: userId, internal_id: userId });
        }
      }
      passport.use(FAKE_LDAP, new FakeLdapStrategy());
      PROVIDERS.push({ name: FAKE_LDAP, type: AuthType.AUTH_FORM, strategy: EnvStrategyType.STRATEGY_LOCAL, provider: FAKE_LDAP });
    });

    afterEach(() => {
      const index = PROVIDERS.findIndex((p) => p.provider === FAKE_LDAP);
      if (index >= 0) PROVIDERS.splice(index, 1);
      passport.unuse(FAKE_LDAP);
    });

    it('should let an LDAP user log in through LDAP while the local lock exists, and clear the lock', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      // The LDAP login is never blocked by the local lock
      await sessionLogin(buildSessionContext(), { email: LOCKOUT_USER.email, password: 'ldap-password' });
      // Any successful login deletes every key for this email
      expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(0);
      const user = await login(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(user.user_email).toEqual(LOCKOUT_USER.email);
    });

    it('should return the generic error instead of the local lock when another form provider exists', async () => {
      // The fake LDAP rejects this email, as LDAP would reject a wrong password
      for (let i = 0; i < 3; i += 1) {
        await expectBadCredentials(sessionLoginAs(UNKNOWN_EMAIL, WRONG_PASSWORD));
      }
      // The local lock exists, it is just not shown
      await expectLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
    });

    describe('with force_local, the local is tried before the LDAP', () => {
      beforeEach(() => {
        vi.spyOn(providersConfiguration, 'isLocalAuthForcedEnabledFromEnv').mockReturnValue(true);
      });

      it('should let an LDAP user log in through LDAP while the local lock exists, and clear the lock', async () => {
        await reachMaxAttempts(LOCKOUT_USER.email);
        // The local refuses the locked email, the LDAP is tried next and is never blocked by the local lock
        await sessionLoginAs(LOCKOUT_USER.email, 'ldap-password');
        expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(0);
        expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
      });

      it('should forget the failed local attempt of an LDAP login', async () => {
        await failLogin(LOCKOUT_USER.email, 1);
        // The LDAP password fails locally first, then logs in through LDAP: the failures are cleared
        await sessionLoginAs(LOCKOUT_USER.email, 'ldap-password');
        expect(await failuresOf(LOCKOUT_USER.email)).toEqual(0);
      });

      it('should still return the generic error when both the local and the LDAP reject the password', async () => {
        await expectBadCredentials(sessionLoginAs(UNKNOWN_EMAIL, WRONG_PASSWORD));
        expect(await failuresOf(UNKNOWN_EMAIL)).toEqual(1);
      });

      it('should not lock an LDAP user one failure below the max attempts', async () => {
        await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
        try {
          await failLogin(LOCKOUT_USER.email, 2);
          // The failed local check would reach the max attempts: it waits for the LDAP, which logs the user in
          await sessionLoginAs(LOCKOUT_USER.email, 'ldap-password');
          expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Active');
          expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(0);
          expect(sendEmails).not.toHaveBeenCalled();
        } finally {
          if (await accountStatusOf(LOCKOUT_USER.email) !== 'Active') {
            await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
          }
        }
      });

      it('should lock once both the local and the LDAP reject the password of the last attempt', async () => {
        await failLogin(UNKNOWN_EMAIL, 2);
        // The generic error, as another form provider exists, but the local failure counts and locks
        await expectBadCredentials(sessionLoginAs(UNKNOWN_EMAIL, WRONG_PASSWORD));
        await expectLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
      });

      it('should set a local account to Locked once both the local and the LDAP reject its last attempt', async () => {
        const publishUserAction = vi.spyOn(userActionListener, 'publishUserAction').mockResolvedValue([]);
        await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
        try {
          await failLogin(LOCKOUT_USER.email, 2);
          // The fake LDAP accepts this user, except this password: the deferred local failure is settled and locks
          await expectBadCredentials(sessionLoginAs(LOCKOUT_USER.email, SLOW_WRONG_PASSWORD));
          expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Locked');
          expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(1);
          expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
            event_scope: 'lock',
            context_data: expect.objectContaining({ username: LOCKOUT_USER.email, lock_type: 'permanent' }),
          }));
          expect(sendEmails).toHaveBeenCalledTimes(1);
        } finally {
          await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
        }
      });

      it('should only undo the failed local attempt of an LDAP login with MFA', async () => {
        await failLogin(MFA_USER.email, 2);
        // The failed local check reaches the max attempts, then the LDAP logs the user in.
        // With MFA, only a valid code clears the lockout: the lock of this attempt is lifted, the earlier failures stay
        await sessionLoginAs(MFA_USER.email, 'ldap-password');
        expect(await getClientBase().exists(keysOf(MFA_USER.email).lock)).toEqual(0);
        expect(await failuresOf(MFA_USER.email)).toEqual(2);
      });

      describe('when the lockout is cleared while a failure waits for a slow LDAP', () => {
        let answerSlowLdap: () => void;

        beforeEach(async () => {
          slowLdapAnswer = new Promise((resolve) => {
            answerSlowLdap = resolve;
          });
          await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
        });

        afterEach(async () => {
          if (await accountStatusOf(LOCKOUT_USER.email) !== 'Active') {
            await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
          }
        });

        // The last attempt fails locally and reaches the max attempts, then waits for the LDAP while clearLockout runs
        const expectNoLockAfterClear = async (clearLockout: () => Promise<unknown>) => {
          await failLogin(LOCKOUT_USER.email, 2);
          const pendingLogin = sessionLoginAs(LOCKOUT_USER.email, SLOW_WRONG_PASSWORD);
          for (let i = 0; i < 100 && !(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)); i += 1) {
            await new Promise((resolve) => {
              setTimeout(resolve, 20);
            });
          }
          expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(1);
          await clearLockout();
          answerSlowLdap();
          // The LDAP rejects the password too: a usual failure, the cleared lock does not come back
          await expectBadCredentials(pendingLogin);
          expect(await accountStatusOf(LOCKOUT_USER.email)).toEqual('Active');
          expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).lock)).toEqual(0);
          expect(sendEmails).not.toHaveBeenCalled();
        };

        it('should not lock the account after a login accepted meanwhile', async () => {
          await expectNoLockAfterClear(() => sessionLoginAs(LOCKOUT_USER.email, 'ldap-password'));
        });

        it('should not lock the account after an administrator reset meanwhile', async () => {
          await expectNoLockAfterClear(() => userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]));
        });
      });
    });
  });

  describe('Activity', () => {
    // The lock events published by the lockout, recorded instead of being sent to the activity listener
    let lockActions: userActionListener.UserLockAction[];
    const mfaUser = () => ({ id: mfaUserId, user_email: MFA_USER.email, otp_activated: true, otp_secret: mfaSecret }) as AuthUser;
    const wrongCode = async () => {
      const code = await totp.generate({ secret: mfaSecret });
      return `${code.slice(0, 5)}${(Number(code[5]) + 1) % 10}`;
    };

    beforeEach(() => {
      lockActions = [];
      vi.spyOn(userActionListener, 'publishUserAction').mockImplementation(async (action) => {
        if (action.event_scope === 'lock') {
          lockActions.push(action as userActionListener.UserLockAction);
        }
        return [];
      });
    });

    it('should publish one event when the max attempts lock an account, attributed to the locked user', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      expect(lockActions).toHaveLength(0);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD, '10.0.0.7'));
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0]).toMatchObject({
        event_type: 'authentication',
        event_scope: 'lock',
        event_access: 'administration',
        status: 'error',
        user: { id: lockoutUserId, origin: { socket: 'query', ip: '10.0.0.7', user_id: lockoutUserId } },
        context_data: { username: LOCKOUT_USER.email, lock_type: 'temporary', lock_duration: LOCK_MINUTES, max_attempts: 3, lock_source: 'form' },
      });
    });

    it('should publish nothing for the attempts rejected during the lock', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      await expectLocked(login(LOCKOUT_USER.email, LOCKOUT_USER.password));
      expect(lockActions).toHaveLength(1);
    });

    it('should publish one event for each new lock', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await expireLock(LOCKOUT_USER.email);
      await reachMaxAttempts(LOCKOUT_USER.email);
      expect(lockActions).toHaveLength(2);
    });

    it('should publish the lock of an unknown email, attributed to the system user', async () => {
      await failLogin(UNKNOWN_EMAIL, 2);
      await expectLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD, '10.0.0.9'));
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0]).toMatchObject({
        event_type: 'authentication',
        event_scope: 'lock',
        event_access: 'administration',
        status: 'error',
        user: { id: SYSTEM_USER.id, origin: { socket: 'query', ip: '10.0.0.9', user_id: SYSTEM_USER.id } },
        context_data: { username: UNKNOWN_EMAIL, lock_type: 'temporary', lock_duration: LOCK_MINUTES, max_attempts: 3, lock_source: 'form' },
      });
    });

    it('should publish the permanent lock of an unknown email as the temporary lock of a day that it really is', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      await failLogin(UNKNOWN_EMAIL, 2);
      // The user gets the same message as for an existing account
      await expectPermanentlyLocked(login(UNKNOWN_EMAIL, WRONG_PASSWORD));
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0].context_data).toEqual({ username: UNKNOWN_EMAIL, lock_type: 'temporary', lock_duration: 24 * 60, max_attempts: 3, lock_source: 'form' });
    });

    it('should publish a permanent lock without any duration', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      try {
        await failLogin(LOCKOUT_USER.email, 2);
        await expectPermanentlyLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
        expect(lockActions).toHaveLength(1);
        expect(lockActions[0].context_data).toEqual({ username: LOCKOUT_USER.email, lock_type: 'permanent', max_attempts: 3, lock_source: 'form' });
      } finally {
        await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
      }
    });

    it('should publish the lock of an external user, never set to Locked', async () => {
      await reachMaxAttempts(EXTERNAL_USER.email);
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0].context_data.username).toEqual(EXTERNAL_USER.email);
    });

    it('should publish the Basic auth as the source of the lock', async () => {
      const basicAuth = () => authenticateUserByBasicAuth(testContext, buildRequest(), { username: LOCKOUT_USER.email, password: WRONG_PASSWORD });
      for (let i = 0; i < 3; i += 1) {
        await basicAuth().catch(() => undefined);
      }
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0]).toMatchObject({ user: { origin: { ip: '127.0.0.1' } }, context_data: { lock_source: 'basic_auth' } });
    });

    it('should publish the MFA code as the source of the lock', async () => {
      const otpLogin = async () => otpUserLogin({ ip: '10.0.0.8', session: { user: {}, save: () => {}, session_provider: 'local' } }, mfaUser(), { code: await wrongCode() });
      await expectBadCredentials(otpLogin());
      await expectBadCredentials(otpLogin());
      await expectLocked(otpLogin());
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0]).toMatchObject({
        user: { id: mfaUserId, origin: { ip: '10.0.0.8' } },
        context_data: { username: MFA_USER.email, lock_source: 'mfa' },
      });
    });

    it('should still return the lock error when the lock event cannot be published', async () => {
      vi.spyOn(userActionListener, 'publishUserAction').mockRejectedValue(new Error('Activity stream unavailable'));
      // The login form and Basic auth (login)
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      // The MFA code
      const otpLogin = async () => otpUserLogin({ session: { user: {}, save: () => {}, session_provider: 'local' } }, mfaUser(), { code: await wrongCode() });
      await expectBadCredentials(otpLogin());
      await expectBadCredentials(otpLogin());
      await expectLocked(otpLogin());
    });

    it('should publish the forgotten password flow as the source of the lock', async () => {
      const transactionId = uuid();
      await redisSetForgotPasswordOtp(transactionId, { email: MFA_USER.email, hashedOtp: bcrypt.hashSync('12345678'), mfa_activated: true, mfa_validated: false, userId: mfaUserId });
      await expectBadCredentials(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      await expectBadCredentials(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      await expectLocked(verifyMfa(testContext, { transactionId, code: await wrongCode() }));
      expect(lockActions).toHaveLength(1);
      expect(lockActions[0].context_data.lock_source).toEqual('forgot_password');
    });

    // The context data is strictly mapped: a field missing from its mappings would fail the indexing of the whole event
    it('should store the temporary and permanent lock events in the activity index', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      // An external user is never set to Locked: the permanent lock lives in Redis only, cleared after each test
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      await reachMaxAttempts(EXTERNAL_USER.email);
      expect(lockActions).toHaveLength(2);
      const eventIds = lockActions.map((_, index) => `${Date.now()}-lock-${index}`);
      const events = lockActions.map((action, index): SseEvent<ActivityStreamEvent> => ({
        id: eventIds[index],
        event: action.event_type,
        data: {
          version: EVENT_ACTIVITY_VERSION,
          type: action.event_type,
          event_access: action.event_access,
          event_scope: action.event_scope,
          prevent_indexing: false,
          status: 'error',
          origin: action.user.origin,
          message: 'detects `account lock`',
          data: action.context_data as unknown as ActivityStreamEvent['data'],
        },
      }));
      try {
        await elIndexElements(testContext, SYSTEM_USER, ENTITY_TYPE_ACTIVITY, await buildActivityHistoryElements(testContext, events));
        const documents = await Promise.all(eventIds.map((id) => elRawGet({ id, index: INDEX_HISTORY }))) as { _source: Record<string, unknown> }[];
        expect(documents.map(({ _source }) => _source)).toEqual([
          expect.objectContaining({
            entity_type: ENTITY_TYPE_ACTIVITY,
            event_scope: 'lock',
            user_id: lockoutUserId,
            context_data: expect.objectContaining({ username: LOCKOUT_USER.email, lock_type: 'temporary', lock_duration: LOCK_MINUTES, max_attempts: 3, lock_source: 'form' }),
          }),
          expect.objectContaining({
            entity_type: ENTITY_TYPE_ACTIVITY,
            event_scope: 'lock',
            context_data: expect.objectContaining({ username: EXTERNAL_USER.email, lock_type: 'permanent', max_attempts: 3, lock_source: 'form' }),
          }),
        ]);
      } finally {
        await elRawDeleteByQuery({ index: READ_INDEX_HISTORY, refresh: true, body: { query: { ids: { values: eventIds } } } });
      }
    });

    it('should publish nothing when the attempt reaching the max attempts has the right password', async () => {
      const otpLogin = async () => otpUserLogin({ session: { user: {}, save: () => {}, session_provider: 'local' } }, mfaUser(), { code: await wrongCode() });
      await expectBadCredentials(otpLogin());
      await expectBadCredentials(otpLogin());
      // The third attempt reaches the max attempts, but its password is right: no lock
      await sessionLoginAs(MFA_USER.email, MFA_USER.password);
      expect(lockActions).toHaveLength(0);
    });
  });
  describe('Email to the administrators', () => {
    // The emails are sent in the background: waits for the sends started by the locks, then returns the sent emails
    const sentEmails = async () => {
      await Promise.all(sendEmails.mock.results.map(({ value }) => value));
      return vi.mocked(smtp.sendMail).mock.calls.map(([args]) => args as { to: string; subject: string; html: string });
    };

    it('should email the administrators when the max attempts lock an account', async () => {
      await failLogin(LOCKOUT_USER.email, 2);
      expect(sendEmails).not.toHaveBeenCalled();
      const beforeLock = new Date();
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      const afterLock = new Date();
      expect(sendEmails).toHaveBeenCalledOnce();
      expect(sendEmails.mock.calls[0][1].id).toEqual(lockoutUserId);
      const lock = sendEmails.mock.calls[0][2];
      expect(lock).toEqual({ lockType: 'temporary', maxAttempts: 3, date: expect.any(Date), remainingMs: LOCK_SECONDS * 1000 });
      // The date of the lock, not of the email: the end of the lock in the email is the one of Redis
      expect(lock.date.getTime()).toBeGreaterThanOrEqual(beforeLock.getTime());
      expect(lock.date.getTime()).toBeLessThanOrEqual(afterLock.getTime());
      const emails = await sentEmails();
      const recipients = emails.map(({ to }) => to);
      expect(recipients).toEqual(expect.arrayContaining([ADMIN_USER.user_email, ADMIN_ACCOUNT.email]));
      expect(recipients).not.toContain(LOCKOUT_USER.email);
      expect(recipients).not.toContain(SERVICE_ACCOUNT_EMAIL);
      expect(recipients).not.toContain(LABEL_MANAGER.email);
      expect(new Set(recipients).size).toEqual(recipients.length);
      const email = emails.find(({ to }) => to === ADMIN_ACCOUNT.email);
      expect(email?.subject).toEqual(LOCKED_USER_EMAIL_TEMPLATE_INPUT.email_object);
      expect(email?.html).toContain(`(${LOCKOUT_USER.email}) has been locked on`);
      expect(email?.html).toContain('after 3 failed authentication attempts.');
      expect(email?.html).toMatch(/The account is locked until \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\./);
    });

    it('should send the emails once per lock, not for the attempts rejected during the lock', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      await expectLocked(login(LOCKOUT_USER.email, LOCKOUT_USER.password));
      expect(sendEmails).toHaveBeenCalledOnce();
    });

    it('should send nothing for the lock of an unknown email', async () => {
      await reachMaxAttempts(UNKNOWN_EMAIL);
      expect(sendEmails).not.toHaveBeenCalled();
      expect(smtp.sendMail).not.toHaveBeenCalled();
    });

    it('should not email again for a new lock of the same account within the hour', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      const firstLockEmails = (await sentEmails()).length;
      expect(firstLockEmails).toBeGreaterThan(0);
      const cooldownMs = await getClientBase().pttl(keysOf(LOCKOUT_USER.email).emailed);
      expect(cooldownMs).toBeGreaterThan(59 * 60 * 1000);
      expect(cooldownMs).toBeLessThanOrEqual(60 * 60 * 1000);
      await expireLock(LOCKOUT_USER.email);
      await reachMaxAttempts(LOCKOUT_USER.email);
      expect(sendEmails).toHaveBeenCalledTimes(2);
      expect(await sentEmails()).toHaveLength(firstLockEmails);
    });

    it('should email again for a new lock once the account logged in', async () => {
      await reachMaxAttempts(LOCKOUT_USER.email);
      const firstLockEmails = (await sentEmails()).length;
      await expireLock(LOCKOUT_USER.email);
      await sessionLoginAs(LOCKOUT_USER.email, LOCKOUT_USER.password);
      expect(await getClientBase().exists(keysOf(LOCKOUT_USER.email).emailed)).toEqual(0);
      await reachMaxAttempts(LOCKOUT_USER.email);
      expect(await sentEmails()).toHaveLength(2 * firstLockEmails);
    });

    it('should tell the administrators that they must unlock a permanent lock', async () => {
      await setLockoutPolicy({ ...LOCKOUT_POLICY, local_auth_lockout_final_action: 'permanent' });
      try {
        await failLogin(LOCKOUT_USER.email, 2);
        await expectPermanentlyLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
        expect(sendEmails.mock.calls[0][2]).toEqual({ lockType: 'permanent', maxAttempts: 3, date: expect.any(Date), remainingMs: 0 });
        const email = (await sentEmails()).find(({ to }) => to === ADMIN_ACCOUNT.email);
        expect(email?.html).toContain('The account is locked until an administrator unlocks it.');
      } finally {
        await userEditField(testContext, ADMIN_USER, lockoutUserId, [{ key: 'account_status', value: ['Active'] }]);
      }
    });

    it('should email the administrators when the MFA code locks an account', async () => {
      const wrongCode = async () => {
        const code = await totp.generate({ secret: mfaSecret });
        return `${code.slice(0, 5)}${(Number(code[5]) + 1) % 10}`;
      };
      const mfaUser = { id: mfaUserId, user_email: MFA_USER.email, otp_activated: true, otp_secret: mfaSecret } as AuthUser;
      const otpLogin = async () => otpUserLogin({ session: { user: {}, save: () => {}, session_provider: 'local' } }, mfaUser, { code: await wrongCode() });
      await expectBadCredentials(otpLogin());
      await expectBadCredentials(otpLogin());
      await expectLocked(otpLogin());
      expect(sendEmails).toHaveBeenCalledOnce();
      expect(sendEmails.mock.calls[0][1].id).toEqual(mfaUserId);
    });

    it('should return the lock error without waiting for the emails', async () => {
      // Sends that end only once the lock error is returned
      let endSends = () => {};
      sendEmails.mockReturnValue(new Promise((resolve) => {
        endSends = resolve;
      }));
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      expect(sendEmails).toHaveBeenCalledOnce();
      endSends();
    });

    it('should still return the lock error, and log a warning, when the emails cannot be sent', async () => {
      const logWarn = vi.spyOn(conf.logApp, 'warn');
      const logError = vi.spyOn(conf.logApp, 'error');
      vi.mocked(smtp.sendMail).mockRejectedValue(new Error('SMTP unavailable'));
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      const emails = await sentEmails();
      expect(logWarn).toHaveBeenCalledWith('Local authentication lockout: the email of a lock cannot be sent to some administrators', expect.objectContaining({
        locked_user_id: lockoutUserId,
        errors_count: emails.length,
        total_count: emails.length,
      }));
      expect(logError).not.toHaveBeenCalledWith(expect.stringContaining('Local authentication lockout: the email'), expect.anything());
    });

    it('should still return the lock error, and log it, when the emails cannot be prepared', async () => {
      const logError = vi.spyOn(conf.logApp, 'error');
      sendEmails.mockRejectedValue(new Error('Cache unavailable'));
      await failLogin(LOCKOUT_USER.email, 2);
      await expectLocked(login(LOCKOUT_USER.email, WRONG_PASSWORD));
      await vi.waitFor(() => {
        expect(logError).toHaveBeenCalledWith('Local authentication lockout: the emails of a lock cannot be sent', expect.objectContaining({ locked_user_id: lockoutUserId }));
      });
    });
  });
});
