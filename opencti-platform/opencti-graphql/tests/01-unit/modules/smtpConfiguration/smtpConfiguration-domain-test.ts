import { describe, it, expect, vi, beforeEach } from 'vitest';
import * as Cache from '../../../../src/database/cache';
import * as Middleware from '../../../../src/database/middleware';
import {
  getSmtpConfiguration,
  getSmtpConfigurationDefaults,
  smtpConfigurationDelete,
  smtpConfigurationEdit,
  smtpConfigurationRefreshTokenUpdate,
  smtpConfigurationTest,
} from '../../../../src/modules/smtpConfiguration/smtpConfiguration-domain';
import { SYSTEM_USER } from '../../../../src/utils/access';

vi.mock('../../../../src/database/smtp', () => ({
  smtpTest: vi.fn(async () => true),
  ALLOW_EMAIL_REWRITE: true,
}));

vi.mock('../../../../src/modules/smtpConfiguration/smtpConfiguration-crypto', () => ({
  decryptSmtpSecret: vi.fn(async (v: string | null | undefined) => v),
  encryptSmtpSecret: vi.fn(async (v: string | null | undefined) => (v ? `encrypted:${v}` : v)),
}));

vi.mock('../../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn(),
}));

vi.mock('../../../../src/database/middleware', () => ({
  patchAttribute: vi.fn(),
}));

vi.mock('../../../../src/database/redis', () => ({
  notify: vi.fn().mockImplementation((_, element) => Promise.resolve(element)),
}));

vi.mock('../../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));

vi.mock('../../../../src/config/conf', async () => {
  const actual = await vi.importActual('../../../../src/config/conf');
  return {
    ...actual,
    TLS_REJECT_UNAUTHORIZED: false,
    BUS_TOPICS: {
      Settings: {
        EDIT_TOPIC: 'SETTINGS_EDIT_TOPIC',
      },
    },
  };
});

const mockContext = { source: 'testing' } as any;
const mockUser = SYSTEM_USER;

const MOCK_SMTP_CONFIG = {
  smtp_enabled: false,
  use_db_config: false,
  forced_sender_email: false,
  hostname: 'smtp.example.com',
  port: 587,
  require_tls: false,
};

const MOCK_SMTP_CONFIG_STORED = {
  smtp_enabled: false,
  use_db_config: false,
  hostname: 'smtp.example.com',
  port: 587,
};

const MOCK_SETTINGS = {
  id: 'settings-id-123',
  entity_type: 'Settings',
  smtp_configuration: MOCK_SMTP_CONFIG_STORED,
} as any;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(Cache.getEntityFromCache).mockResolvedValue(MOCK_SETTINGS);
});

// ---------- getSmtpConfiguration ----------

describe('getSmtpConfiguration', () => {
  it('should return the smtp_configuration from settings', async () => {
    const result = await getSmtpConfiguration(mockContext, mockUser);
    expect(result).toEqual(MOCK_SMTP_CONFIG);
    expect(Cache.getEntityFromCache).toHaveBeenCalledOnce();
  });

  it('should expose the stored require_tls', async () => {
    vi.mocked(Cache.getEntityFromCache).mockResolvedValue({ ...MOCK_SETTINGS, smtp_configuration: { ...MOCK_SMTP_CONFIG_STORED, require_tls: true } });
    const result = await getSmtpConfiguration(mockContext, mockUser);
    expect(result?.require_tls).toBe(true);
  });

  it('should expose require_tls following tls:reject_unauthorized when it is not stored', async () => {
    const result = await getSmtpConfiguration(mockContext, mockUser);
    expect(result?.require_tls).toBe(false);
  });

  it('should return null when settings has no smtp_configuration', async () => {
    vi.mocked(Cache.getEntityFromCache).mockResolvedValue({ ...MOCK_SETTINGS, smtp_configuration: undefined });
    const result = await getSmtpConfiguration(mockContext, mockUser);
    expect(result).toBeNull();
  });
});

// ---------- getSmtpConfigurationDefaults ----------

describe('getSmtpConfigurationDefaults', () => {
  it('should follow tls:reject_unauthorized for require_tls', () => {
    expect(getSmtpConfigurationDefaults()).toEqual({ require_tls: false });
  });
});

// ---------- smtpConfigurationEdit ----------

describe('smtpConfigurationEdit', () => {
  const updatedSettings = {
    ...MOCK_SETTINGS,
    smtp_configuration: { ...MOCK_SMTP_CONFIG_STORED, hostname: 'updated.example.com', smtp_enabled: true },
  };

  beforeEach(() => {
    vi.mocked(Middleware.patchAttribute).mockResolvedValue({ element: updatedSettings } as any);
  });

  it('should patch settings with smtp_configuration and return it', async () => {
    const result = await smtpConfigurationEdit(mockContext, mockUser, {
      smtp_enabled: true,
      use_db_config: false,
      hostname: 'updated.example.com',
      port: 587,
    });
    expect(result).toEqual({ ...updatedSettings.smtp_configuration, forced_sender_email: false, require_tls: false });
    expect(Middleware.patchAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      MOCK_SETTINGS.id,
      'Settings',
      expect.objectContaining({ smtp_configuration: expect.any(Object) }),
    );
  });

  it('should return require_tls following tls:reject_unauthorized when it is not stored', async () => {
    const result = await smtpConfigurationEdit(mockContext, mockUser, { smtp_enabled: true });
    expect(result.require_tls).toBe(false);
  });

  it('should store require_tls only when it is in the input', async () => {
    await smtpConfigurationEdit(mockContext, mockUser, { smtp_enabled: true });
    const [,,,, patch] = vi.mocked(Middleware.patchAttribute).mock.calls[0];
    expect((patch as any).smtp_configuration).not.toHaveProperty('require_tls');
    vi.mocked(Middleware.patchAttribute).mockClear();
    await smtpConfigurationEdit(mockContext, mockUser, { smtp_enabled: true, require_tls: true });
    const [,,,, patchWithRequireTls] = vi.mocked(Middleware.patchAttribute).mock.calls[0];
    expect((patchWithRequireTls as any).smtp_configuration).toHaveProperty('require_tls', true);
  });

  it('should wrap input in smtp_configuration key when calling patchAttribute', async () => {
    await smtpConfigurationEdit(mockContext, mockUser, { smtp_enabled: true, use_db_config: false, port: 587 });
    const patch = (vi.mocked(Middleware.patchAttribute).mock.calls[0] as any[])[4];
    expect(patch).toHaveProperty('smtp_configuration');
    expect(Object.keys(patch)).toEqual(['smtp_configuration']);
  });

  it('should merge new fields over existing stored configuration (partial edit)', async () => {
    await smtpConfigurationEdit(mockContext, mockUser, { smtp_enabled: true });
    const patch = (vi.mocked(Middleware.patchAttribute).mock.calls[0] as any[])[4];
    const storedConfig = patch.smtp_configuration;
    // new field must be applied
    expect(storedConfig.smtp_enabled).toBe(true);
    // pre-existing fields from MOCK_SETTINGS must be preserved
    expect(storedConfig.hostname).toBe(MOCK_SMTP_CONFIG_STORED.hostname);
    expect(storedConfig.port).toBe(MOCK_SMTP_CONFIG_STORED.port);
  });

  it('should reject port 25', async () => {
    await expect(smtpConfigurationEdit(mockContext, mockUser, { port: 25 }))
      .rejects.toThrow('Port 25 is not allowed for SMTP configuration');
    expect(Middleware.patchAttribute).not.toHaveBeenCalled();
  });

  it('should reject basic auth without username or password', async () => {
    await expect(smtpConfigurationEdit(mockContext, mockUser, { auth_type: 'basic' as any, username: 'user' }))
      .rejects.toThrow('username and password are required for basic authentication');
    expect(Middleware.patchAttribute).not.toHaveBeenCalled();
  });

  it('should reject oauth2 without required fields', async () => {
    await expect(smtpConfigurationEdit(mockContext, mockUser, { auth_type: 'oauth2' as any, oauth_client_id: 'id' }))
      .rejects.toThrow('oauth_client_id, oauth_client_secret and oauth_issuer are required for OAuth2 authentication');
    expect(Middleware.patchAttribute).not.toHaveBeenCalled();
  });

  it('should encrypt secrets before storing', async () => {
    await smtpConfigurationEdit(mockContext, mockUser, {
      smtp_enabled: true,
      use_db_config: true,
      auth_type: 'basic' as any,
      username: 'user',
      password: 'secret-password',
    });
    const patch = (vi.mocked(Middleware.patchAttribute).mock.calls[0] as any[])[4];
    const storedConfig = patch.smtp_configuration;
    expect(storedConfig).not.toHaveProperty('password');
    expect(storedConfig).toHaveProperty('password_encrypted');
    expect(storedConfig.password_encrypted).toBe('encrypted:secret-password');
  });

  it('should drop oauth_access_token from stored input', async () => {
    await smtpConfigurationEdit(mockContext, mockUser, {
      smtp_enabled: true,
      use_db_config: true,
      oauth_access_token: 'ephemeral-token',
    });
    const patch = (vi.mocked(Middleware.patchAttribute).mock.calls[0] as any[])[4];
    expect(patch.smtp_configuration).not.toHaveProperty('oauth_access_token');
  });

  it('should not include secrets in publishUserAction audit log', async () => {
    const { publishUserAction } = await import('../../../../src/listener/UserActionListener');
    await smtpConfigurationEdit(mockContext, mockUser, {
      hostname: 'smtp.example.com',
      password: 'secret',
      oauth_client_secret: 'oauth-secret',
    });
    const call = vi.mocked(publishUserAction).mock.calls[0][0];
    const contextData = call.context_data as { input: Record<string, unknown> };
    expect(contextData.input).toHaveProperty('hostname');
    expect(contextData.input).not.toHaveProperty('password');
    expect(contextData.input).not.toHaveProperty('password_encrypted');
    expect(contextData.input).not.toHaveProperty('oauth_client_secret');
    expect(contextData.input).not.toHaveProperty('oauth_client_secret_encrypted');
  });
});

describe('smtpConfigurationRefreshTokenUpdate', () => {
  it('should replace and encrypt the stored OAuth2 refresh token', async () => {
    vi.mocked(Cache.getEntityFromCache).mockResolvedValue({
      ...MOCK_SETTINGS,
      smtp_configuration: {
        ...MOCK_SMTP_CONFIG_STORED,
        use_db_config: true,
        auth_type: 'oauth2',
        oauth_refresh_token_encrypted: 'old-refresh-token',
      },
    });
    vi.mocked(Middleware.patchAttribute).mockResolvedValue({ element: MOCK_SETTINGS } as any);

    await smtpConfigurationRefreshTokenUpdate(mockContext, mockUser, 'old-refresh-token', 'new-refresh-token');

    const patch = (vi.mocked(Middleware.patchAttribute).mock.calls[0] as any[])[4];
    expect(patch.smtp_configuration.oauth_refresh_token_encrypted).toBe('encrypted:new-refresh-token');
    expect(patch.smtp_configuration).not.toHaveProperty('oauth_refresh_token');
  });

  it('should not overwrite a refresh token that was already rotated', async () => {
    vi.mocked(Cache.getEntityFromCache).mockResolvedValue({
      ...MOCK_SETTINGS,
      smtp_configuration: {
        ...MOCK_SMTP_CONFIG_STORED,
        use_db_config: true,
        auth_type: 'oauth2',
        oauth_refresh_token_encrypted: 'already-rotated-token',
      },
    });

    await smtpConfigurationRefreshTokenUpdate(mockContext, mockUser, 'old-refresh-token', 'new-refresh-token');

    expect(Middleware.patchAttribute).not.toHaveBeenCalled();
  });
});

// ---------- smtpConfigurationDelete ----------

describe('smtpConfigurationDelete', () => {
  beforeEach(() => {
    vi.mocked(Middleware.patchAttribute).mockResolvedValue({ element: MOCK_SETTINGS } as any);
  });

  it('should patch smtp_configuration to null and return true', async () => {
    const result = await smtpConfigurationDelete(mockContext, mockUser);
    expect(result).toBe(true);
    expect(Middleware.patchAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      MOCK_SETTINGS.id,
      'Settings',
      { smtp_configuration: null },
    );
  });

  it('should publish a delete audit log', async () => {
    const { publishUserAction } = await import('../../../../src/listener/UserActionListener');
    await smtpConfigurationDelete(mockContext, mockUser);
    expect(vi.mocked(publishUserAction)).toHaveBeenCalledWith(
      expect.objectContaining({ event_scope: 'delete', event_access: 'administration' }),
    );
  });


});

// ---------- smtpConfigurationTest ----------

describe('smtpConfigurationTest', () => {
  it('should delegate to smtpTest and return true on success', async () => {
    const { smtpTest } = await import('../../../../src/database/smtp');
    vi.mocked(smtpTest).mockResolvedValueOnce(true);
    const result = await smtpConfigurationTest(mockContext, mockUser, 'test@example.com');
    expect(result).toBe(true);
    expect(smtpTest).toHaveBeenCalledWith('test@example.com');
  });

  it('should propagate errors thrown by smtpTest', async () => {
    const { smtpTest } = await import('../../../../src/database/smtp');
    vi.mocked(smtpTest).mockRejectedValueOnce(new Error('connection refused'));
    await expect(smtpConfigurationTest(mockContext, mockUser, 'test@example.com'))
      .rejects.toThrow('connection refused');
  });
});

