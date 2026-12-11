import bcrypt from 'bcryptjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { askSendOtp, changePassword, verifyMfa, verifyOtp } from '../../../../src/modules/auth/auth-domain';
import { redisGetForgotPasswordOtp, redisGetForgotPasswordOtpPointer } from '../../../../src/database/redis';
import { findById, getUserByEmail, userEditField } from '../../../../src/modules/user/user-domain';
import { loadLocalAuthLockout } from '../../../../src/domain/local-auth-lockout';
import { sendMail } from '../../../../src/database/smtp';
import { FunctionalError } from '../../../../src/config/errors';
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

vi.mock('../../../../src/database/smtp', () => ({
  sendMail: vi.fn(),
  smtpComputeFrom: vi.fn(async () => 'opencti@test.com'),
}));

vi.mock('../../../../src/utils/safeEjs.client', () => ({
  safeRender: vi.fn(async () => '<p>mail</p>'),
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
    await expect(verifyOtp(testContext, { transactionId: 'unknown', otp: INHERITED_OTP }))
      .rejects.toThrow('Password reset code expired or not found. Please request a new one.');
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

describe('forgot password when a step fails', () => {
  const OTP = '12345678';

  beforeEach(() => {
    vi.mocked(redisGetForgotPasswordOtp).mockResolvedValue({ hashedOtp: bcrypt.hashSync(OTP, 4), email: 'user@test.com', mfa_activated: false, mfa_validated: false, userId: 'user-id', ttl: 600 });
    vi.mocked(findById).mockResolvedValue({ id: 'user-id', name: 'User' } as never);
  });

  afterEach(() => {
    vi.mocked(redisGetForgotPasswordOtp).mockReset();
    vi.mocked(findById).mockReset();
    vi.mocked(userEditField).mockReset();
  });

  it('should let a password policy refusal reach the user', async () => {
    vi.mocked(userEditField).mockRejectedValue(FunctionalError('Invalid password: Must contain at least 1 number'));
    await expect(changePassword(testContext, { transactionId: 'transaction', otp: OTP, newPassword: 'password' })).rejects.toMatchObject({
      message: 'Invalid password: Must contain at least 1 number',
      extensions: { code: 'FUNCTIONAL_ERROR' },
    });
  });

  it('should answer an unknown error without its cause when the change fails otherwise', async () => {
    vi.mocked(userEditField).mockRejectedValue(new Error('connect ECONNREFUSED 10.0.0.12:9200'));
    const result = changePassword(testContext, { transactionId: 'transaction', otp: OTP, newPassword: 'password' });
    await expect(result).rejects.toMatchObject({
      message: 'Password change failed, please try again.',
      extensions: { code: 'UNKNOWN_ERROR', data: { http_status: 500 } },
    });
    await expect(result).rejects.not.toHaveProperty('extensions.data.cause');
  });

  it('should answer an unknown error when the reset code cannot be sent', async () => {
    vi.mocked(getUserByEmail).mockResolvedValue({ user_email: 'user@test.com', name: 'User', id: 'user-id' } as never);
    vi.mocked(redisGetForgotPasswordOtpPointer).mockResolvedValue({ ttl: 0 } as never);
    vi.mocked(sendMail).mockRejectedValue(new Error('SMTP connection refused'));
    await expect(askSendOtp(testContext, { email: 'user@test.com' })).rejects.toMatchObject({
      message: 'Unable to send password reset code. Please try again later or contact your administrator.',
      extensions: { code: 'UNKNOWN_ERROR', data: { http_status: 500 } },
    });
    expect(sendMail).toHaveBeenCalled();
  });
});
