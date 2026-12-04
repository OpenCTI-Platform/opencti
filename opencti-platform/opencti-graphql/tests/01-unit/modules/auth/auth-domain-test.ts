import bcrypt from 'bcryptjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { changePassword, verifyMfa, verifyOtp } from '../../../../src/modules/auth/auth-domain';
import { redisGetForgotPasswordOtp } from '../../../../src/database/redis';
import { findById, userEditField } from '../../../../src/modules/user/user-domain';
import { loadLocalAuthLockout } from '../../../../src/domain/local-auth-lockout';
import { testContext } from '../../../utils/testQuery';

vi.mock('../../../../src/database/redis', () => ({
  OTP_TTL: 600,
  redisGetForgotPasswordOtp: vi.fn(),
  redisGetForgotPasswordOtpPointer: vi.fn(),
  redisSetForgotPasswordOtp: vi.fn(),
  redisDelForgotPassword: vi.fn(),
}));

vi.mock('../../../../src/modules/user/user-domain', () => ({
  AVAILABLE_LANGUAGES: ['auto', 'en-us'],
  findById: vi.fn(),
  getUserByEmail: vi.fn(),
  userEditField: vi.fn(),
}));

vi.mock('../../../../src/domain/local-auth-lockout', () => ({
  loadLocalAuthLockout: vi.fn(),
  clearLocalAuthLockout: vi.fn(),
}));

vi.mock('../../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn(async () => ({})),
}));

vi.mock('../../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));

describe('forgot password with an unknown transaction', () => {
  const prototype = Object.prototype as Record<string, unknown>;
  const INHERITED_OTP = '12345678';

  beforeEach(() => {
    vi.mocked(redisGetForgotPasswordOtp).mockResolvedValue(null);
    prototype.hashedOtp = bcrypt.hashSync(INHERITED_OTP, 4);
    prototype.userId = 'inherited-user-id';
    prototype.email = 'inherited@test.com';
    prototype.mfa_activated = true;
    prototype.mfa_validated = true;
  });

  afterEach(() => {
    delete prototype.hashedOtp;
    delete prototype.userId;
    delete prototype.email;
    delete prototype.mfa_activated;
    delete prototype.mfa_validated;
  });

  it('should refuse to verify the code', async () => {
    await expect(verifyOtp(testContext, { transactionId: 'unknown', otp: INHERITED_OTP })).rejects.toMatchObject({
      message: 'Password reset code expired or not found. Please request a new one.',
      extensions: { code: 'AUTH_FAILURE', data: { http_status: 401 } },
    });
  });

  it('should refuse to verify the MFA code', async () => {
    await expect(verifyMfa(testContext, { transactionId: 'unknown', code: '000000' }))
      .rejects.toThrow('Bad login or password');
    expect(findById).not.toHaveBeenCalled();
  });

  it('should refuse to change the password', async () => {
    await expect(changePassword(testContext, { transactionId: 'unknown', otp: INHERITED_OTP, newPassword: 'new-password' }))
      .rejects.toThrow('Password reset code expired or not found. Please request a new one.');
    expect(userEditField).not.toHaveBeenCalled();
  });
});

describe('forgot password for a user deleted after the code was sent', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(redisGetForgotPasswordOtp).mockResolvedValue({
      hashedOtp: bcrypt.hashSync('12345678', 4),
      email: 'deleted@test.com',
      mfa_activated: true,
      mfa_validated: false,
      userId: 'deleted-user-id',
      ttl: 600,
    });
    vi.mocked(findById).mockResolvedValue(undefined);
  });

  it('should refuse to verify the MFA code', async () => {
    await expect(verifyMfa(testContext, { transactionId: 'known', code: '000000' }))
      .rejects.toThrow('Bad login or password');
    expect(findById).toHaveBeenCalledWith(testContext, expect.anything(), 'deleted-user-id');
    expect(loadLocalAuthLockout).not.toHaveBeenCalled();
  });
});

describe('forgot password with a wrong code', () => {
  it('should answer an authentication failure', async () => {
    vi.mocked(redisGetForgotPasswordOtp).mockResolvedValue({ hashedOtp: bcrypt.hashSync('12345678', 4), email: 'user@test.com' } as never);
    await expect(verifyOtp(testContext, { transactionId: 'transaction', otp: '87654321' })).rejects.toMatchObject({
      message: 'Invalid password reset code. Please check the code and try again.',
      extensions: { code: 'AUTH_FAILURE', data: { http_status: 401 } },
    });
  });
});
