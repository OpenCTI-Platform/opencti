import { describe, it, expect, vi, beforeEach } from 'vitest';
import { addUser, addUserToken, addUserTokenByAdmin, revokeUserToken } from '../../../../src/modules/user/user-domain';
import { createEntity, updateAttribute } from '../../../../src/database/middleware';
import { publishUserAction } from '../../../../src/listener/UserActionListener';
import { ENTITY_TYPE_USER } from '../../../../src/schema/internalObject';
import { TokenDuration } from '../../../../src/generated/graphql';
import type { AuthContext, AuthUser } from '../../../../src/types/user';
import { isUserHasCapability } from '../../../../src/utils/access';

vi.mock('../../../../src/utils/access', async () => {
  const actual: any = await vi.importActual('../../../../src/utils/access');
  return {
    ...actual,
    isUserHasCapability: vi.fn(),
  };
});

vi.mock('../../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/config/conf')>();
  return {
    ...actual,
    ENABLED_DEMO_MODE: false,
  };
});

vi.mock('../../../../src/database/middleware', () => ({
  createEntity: vi.fn(),
  createRelation: vi.fn().mockResolvedValue({}),
  updateAttribute: vi.fn().mockResolvedValue({ element: { id: 'user-id' } }),
}));
vi.mock('../../../../src/listener/UserActionListener');
vi.mock('../../../../src/database/redis', () => ({
  notify: vi.fn(),
}));
vi.mock('../../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn().mockResolvedValue({}),
}));
vi.mock('../../../../src/database/middleware-loader', () => ({
  internalLoadById: vi.fn(),
}));
import { internalLoadById } from '../../../../src/database/middleware-loader';
import { notify } from '../../../../src/database/redis';
import { elLoadBy } from '../../../../src/database/engine';
import { lockAccountAfterFailedAttempts, validateAndNormalizeEmailInput } from '../../../../src/modules/user/user-domain';

vi.mock('../../../../src/database/session', () => ({
  killUserSessions: vi.fn(),
}));

describe('User Domain', () => {
  const context = {
    user: { id: 'admin-id' },
  } as AuthContext;

  const user = {
    id: 'user-id',
    user_email: 'test@test.com',
  } as AuthUser;

  beforeEach(() => {
    vi.clearAllMocks();
    (internalLoadById as any).mockResolvedValue(user);
    (isUserHasCapability as any).mockReturnValue(true);
    vi.mocked(createEntity).mockResolvedValue({
      element: {
        id: 'created-user-id',
        name: 'Automation account',
        user_service_account: true,
        user_email: 'automatic+generated@opencti.invalid',
      },
      isCreation: true,
    } as never);
  });

  it('uses the service account name in the creation audit message', async () => {
    await addUser(context, user, {
      name: 'Automation account',
      user_service_account: true,
      prevent_default_groups: true,
    });

    expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
      message: 'creates user `Automation account`',
      context_data: expect.objectContaining({
        id: 'created-user-id',
        entity_type: ENTITY_TYPE_USER,
        entity_name: 'Automation account',
      }),
    }));
  });

  describe('addUserToken', () => {
    it('should generate token, patch user and log audit action', async () => {
      const input = {
        name: 'Test Token',
        duration: TokenDuration.Days_30,
      };

      const result = await addUserToken(context, user, input);

      // Verify result structure
      expect(result).toHaveProperty('token_id');
      expect(result).toHaveProperty('plaintext_token');
      expect(result).toHaveProperty('masked_token');
      expect(result).toHaveProperty('expires_at');
      expect(result.expires_at).not.toBeNull();

      // Verify updateAttribute call
      expect(updateAttribute).toHaveBeenCalledWith(
        context,
        user,
        user.id,
        ENTITY_TYPE_USER,
        expect.arrayContaining([
          expect.objectContaining({
            key: 'api_tokens',
            value: expect.arrayContaining([
              expect.objectContaining({
                name: 'Test Token',
                masked_token: result.masked_token,
              }),
            ]),
            operation: 'add',
          }),
        ]),
      );

      // Verify audit log
      expect(publishUserAction).toHaveBeenCalledWith({
        user,
        event_type: 'mutation',
        event_scope: 'update',
        event_access: 'administration',
        message: expect.stringContaining('generated a new API token \'Test Token\''),
        context_data: {
          id: user.id,
          entity_type: ENTITY_TYPE_USER,
          input: expect.objectContaining({
            name: 'Test Token',
            token_id: result.token_id,
          }),
        },
      });

      // Verify notify call
      expect(notify).toHaveBeenCalled();
    });

    it('should handle infinite duration', async () => {
      const input = {
        name: 'Permanent Token',
        duration: TokenDuration.Unlimited,
      };

      const result = await addUserToken(context, user, input);

      expect(result.expires_at).toBeNull();
      expect(publishUserAction).toHaveBeenCalled();
      expect(publishUserAction).toHaveBeenCalled();
    });
  });

  describe('addUserTokenByAdmin', () => {
    it('uses the service account name in the audit message', async () => {
      const serviceAccount = {
        ...user,
        name: 'Automation account',
        user_service_account: true,
      } as AuthUser;
      (internalLoadById as any).mockResolvedValue(serviceAccount);

      await addUserTokenByAdmin(context, user, serviceAccount.id, { name: 'Admin Token' });

      expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
        message: expect.stringContaining("for user 'Automation account'"),
        context_data: expect.objectContaining({
          entity_name: 'Automation account',
        }),
      }));
    });

    it('keeps using the email in the audit message for regular users', async () => {
      const regularUser = {
        ...user,
        name: 'Regular account',
        user_service_account: false,
      } as AuthUser;
      (internalLoadById as any).mockResolvedValue(regularUser);

      await addUserTokenByAdmin(context, user, regularUser.id, { name: 'Admin Token' });

      expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
        message: expect.stringContaining(`for user '${regularUser.user_email}'`),
        context_data: expect.objectContaining({
          entity_name: 'Regular account',
        }),
      }));
    });
  });

  describe('revokeUserToken', () => {
    it('should revoke existing token', async () => {
      const userWithToken = {
        ...user,
        api_tokens: [{
          id: 'token-id',
          name: 'Test Token',
          hash: 'hash',
          created_at: 'date',
          expires_at: null,
          masked_token: '****',
        }],
      } as unknown as AuthUser;

      (internalLoadById as any).mockResolvedValue(userWithToken);

      await revokeUserToken(context, userWithToken, 'token-id');

      expect(updateAttribute).toHaveBeenCalledWith(
        context,
        userWithToken,
        user.id,
        ENTITY_TYPE_USER,
        expect.arrayContaining([
          expect.objectContaining({
            key: 'api_tokens',
            value: expect.arrayContaining([expect.objectContaining({ id: 'token-id' })]),
            operation: 'remove',
          }),
        ]),
      );
      expect(publishUserAction).toHaveBeenCalled();
    });

    it('should still publish the audit when the cache invalidation fails', async () => {
      const userWithToken = { ...user, api_tokens: [{ id: 'token-id', name: 'Test Token' }] } as unknown as AuthUser;
      (notify as any).mockRejectedValueOnce(new Error('Cache unavailable'));

      await expect(revokeUserToken(context, userWithToken, 'token-id'))
        .rejects.toThrow('Cache unavailable');

      expect(updateAttribute).toHaveBeenCalledOnce();
      expect(publishUserAction).toHaveBeenCalledOnce();
    });

    it('should throw if token not found', async () => {
      await expect(revokeUserToken(context, user, 'token-id'))
        .rejects.toThrow('Token not found');
    });

    it('should re-send cache invalidation before throwing if token already removed from storage', async () => {
      await expect(revokeUserToken(context, user, 'token-id'))
        .rejects.toThrow('Token not found');

      expect(updateAttribute).not.toHaveBeenCalled();
      expect(notify).toHaveBeenCalledWith(expect.anything(), user, user);
    });
  });
});

vi.mock('../../../../src/database/engine', () => ({
  elLoadBy: vi.fn(),
}));

describe('validateAndNormalizeEmailInput', () => {
  const context = {
    user: { id: 'admin-id' },
  } as AuthContext;

  const userId = 'user-id';

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should ignore inputs that are not user_email', async () => {
    const input = { key: 'firstname', value: ['John'] };

    await validateAndNormalizeEmailInput(context, userId, input);

    expect(elLoadBy).not.toHaveBeenCalled();
    expect(input.value).toEqual(['John']);
  });

  it('should reject whitespace-only email values', async () => {
    const input = { key: 'user_email', value: ['   '] };
    await expect(validateAndNormalizeEmailInput(context, userId, input))
      .rejects.toThrow('The email you have provided is not valid');
  });

  it('should reject a non-string email value', async () => {
    const input = { key: 'user_email', value: [42] };
    await expect(validateAndNormalizeEmailInput(context, 'user-id', input))
      .rejects.toThrow('The email you have provided is not valid');
  });

  it('should lowercase and trim the email before checking for duplicates', async () => {
    (elLoadBy as any).mockResolvedValue(null);
    const input = { key: 'user_email', value: ['  Victim@Example.COM  '] };

    await validateAndNormalizeEmailInput(context, userId, input);

    expect(input.value).toEqual(['victim@example.com']);
    expect(elLoadBy).toHaveBeenCalledWith(
      context,
      expect.anything(),
      'user_email',
      'victim@example.com',
      expect.anything(),
    );
  });

  it('should allow a user to keep their own email (self no-op, same or different case)', async () => {
    (elLoadBy as any).mockResolvedValue({ internal_id: userId });
    const input = { key: 'user_email', value: ['Test@Test.com'] };

    await expect(validateAndNormalizeEmailInput(context, userId, input)).resolves.not.toThrow();
    expect(input.value).toEqual(['test@test.com']);
  });

  it('should reject a case-variant duplicate of another user\'s email (GHSA-vrrj-h9rx-9g7g)', async () => {
    (elLoadBy as any).mockResolvedValue({ internal_id: 'victim-id' });
    const input = { key: 'user_email', value: ['Victim@Example.com'] };

    await expect(validateAndNormalizeEmailInput(context, userId, input))
      .rejects.toThrow('User already exists');
  });

  it('should reject an exact-match duplicate of another user\'s email', async () => {
    (elLoadBy as any).mockResolvedValue({ internal_id: 'victim-id' });
    const input = { key: 'user_email', value: ['victim@example.com'] };

    await expect(validateAndNormalizeEmailInput(context, userId, input))
      .rejects.toThrow('User already exists');
  });
});

describe('lockAccountAfterFailedAttempts', () => {
  const lockable = { id: 'user-id', account_status: 'Active', user_service_account: false, external: false };

  beforeEach(() => {
    vi.clearAllMocks();
    (internalLoadById as any).mockResolvedValue(lockable);
    (isUserHasCapability as any).mockReturnValue(true);
  });

  // The lock is already set in Redis: the caller must still get to publish it and throw the lock error
  it('should not throw when the account cannot be set to Locked', async () => {
    (updateAttribute as any).mockRejectedValueOnce(new Error('Lock timeout'));
    await expect(lockAccountAfterFailedAttempts(lockable)).resolves.toBeUndefined();
    expect(updateAttribute).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      'user-id',
      ENTITY_TYPE_USER,
      expect.arrayContaining([expect.objectContaining({ key: 'account_status', value: ['Locked'] })]),
      expect.anything(),
    );
  });
});
