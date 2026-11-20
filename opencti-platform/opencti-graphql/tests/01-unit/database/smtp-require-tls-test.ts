import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  createTransport: vi.fn((_options: Record<string, any>) => ({ verify: async () => true, sendMail: async () => ({ messageId: 'stub' }) })),
  warn: vi.fn(),
}));

vi.mock('nodemailer', () => ({ default: { createTransport: mocks.createTransport } }));

vi.mock('../../../src/config/tracing', () => ({ meterManager: { emailSent: vi.fn() } }));

vi.mock('../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn(async () => ({ platform_title: 'OpenCTI', platform_email: 'platform@example.com' })),
}));

const CREDENTIALS = { 'smtp:username': 'user', 'smtp:password': 'secret' };

// SMTP options from the configuration file are read once, when the module is loaded:
// reload it with the given global TLS default and smtp configuration.
const loadSmtp = async (tlsRejectUnauthorized: boolean, smtpConfig: Record<string, unknown> = {}) => {
  vi.resetModules();
  vi.doMock('../../../src/config/conf', async (importOriginal) => {
    const actual = await importOriginal<typeof import('../../../src/config/conf')>();
    const config: Record<string, unknown> = { 'smtp:enabled': true, 'smtp:use_ssl': false, ...smtpConfig };
    // smtp keys only come from the test configuration, whatever the local configuration files contain
    const isSmtpKey = (key: string) => key.startsWith('smtp:');
    return {
      ...actual,
      TLS_REJECT_UNAUTHORIZED: tlsRejectUnauthorized,
      default: { ...actual.default, get: (key: string) => (isSmtpKey(key) ? config[key] : actual.default.get(key)) },
      booleanConf: (key: string, defaultValue: boolean) => {
        if (!isSmtpKey(key)) return actual.booleanConf(key, defaultValue);
        return key in config ? config[key] : defaultValue;
      },
      logApp: { ...actual.logApp, info: vi.fn(), warn: mocks.warn },
    };
  });
  return import('../../../src/database/smtp');
};

// Options given to nodemailer when the module was loaded
const transportOptions = () => mocks.createTransport.mock.calls[mocks.createTransport.mock.calls.length - 1][0];
const smtpWarnings = () => mocks.warn.mock.calls.map(([message]) => String(message)).filter((message) => message.includes('[OPENCTI] SMTP'));

describe('SMTP require TLS', () => {
  beforeEach(() => {
    mocks.createTransport.mockClear();
    mocks.warn.mockClear();
  });

  it('should not require STARTTLS when disabled globally', async () => {
    await loadSmtp(false, CREDENTIALS);
    expect(transportOptions().requireTLS).toBe(false);
  });

  it('should require STARTTLS when enabled globally', async () => {
    await loadSmtp(true, CREDENTIALS);
    expect(transportOptions().requireTLS).toBe(true);
  });

  it('should let smtp:require_tls override the global TLS option', async () => {
    await loadSmtp(false, { ...CREDENTIALS, 'smtp:require_tls': true });
    expect(transportOptions().requireTLS).toBe(true);
    await loadSmtp(true, { ...CREDENTIALS, 'smtp:require_tls': false });
    expect(transportOptions().requireTLS).toBe(false);
  });

  it('should not require STARTTLS without credentials', async () => {
    await loadSmtp(true);
    expect(transportOptions().requireTLS).toBeUndefined();
  });

  it('should not require STARTTLS with implicit TLS', async () => {
    await loadSmtp(true, { ...CREDENTIALS, 'smtp:use_ssl': true });
    expect(transportOptions().requireTLS).toBeUndefined();
  });

  it('should warn at startup when the credentials can be sent without TLS', async () => {
    const { checkSmtpSecurity } = await loadSmtp(false, CREDENTIALS);
    checkSmtpSecurity();
    expect(smtpWarnings()).toEqual([expect.stringContaining('smtp:require_tls=false')]);
  });

  it('should warn at startup when the server certificate is not verified', async () => {
    const { checkSmtpSecurity } = await loadSmtp(false, { ...CREDENTIALS, 'smtp:require_tls': true });
    checkSmtpSecurity();
    expect(smtpWarnings()).toEqual([expect.stringContaining('smtp:reject_unauthorized=false')]);
  });

  it('should not warn when STARTTLS is required and the certificate verified', async () => {
    const { checkSmtpSecurity } = await loadSmtp(true, CREDENTIALS);
    checkSmtpSecurity();
    expect(smtpWarnings()).toEqual([]);
  });

  it('should not warn without credentials or when SMTP is disabled', async () => {
    const withoutCredentials = await loadSmtp(false);
    withoutCredentials.checkSmtpSecurity();
    const disabled = await loadSmtp(false, { ...CREDENTIALS, 'smtp:enabled': false });
    disabled.checkSmtpSecurity();
    expect(smtpWarnings()).toEqual([]);
  });
});
