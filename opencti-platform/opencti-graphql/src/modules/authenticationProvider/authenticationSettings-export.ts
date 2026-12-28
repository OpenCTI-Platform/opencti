import { LOCAL_AUTH_LOCKOUT_DEFAULTS, LOCAL_AUTH_LOCKOUT_KEYS } from '../../domain/local-auth-lockout-defaults';
import { getSettingsFromDatabase } from '../../domain/settings';
import type { BasicStoreSettings } from '../../types/settings';
import type { AuthContext } from '../../types/user';
import { exportAuthenticationMapping } from './authenticationProvider-export';

export const CERT_AUTH_FIELDS = ['enabled', 'description', 'button_label_override'] as const;
export const HEADERS_AUTH_FIELDS = [...CERT_AUTH_FIELDS, 'logout_uri', 'headers_audit'] as const;

export const localAuthLockoutOf = (settings: BasicStoreSettings) => {
  return Object.fromEntries(LOCAL_AUTH_LOCKOUT_KEYS.map((key) => [key, settings[key] ?? LOCAL_AUTH_LOCKOUT_DEFAULTS[key]]));
};

const exportMethod = (method: Record<string, any> | undefined, fields: readonly string[]) => (method ? {
  ...Object.fromEntries(fields.map((field) => [field, method[field] ?? null])),
  ...exportAuthenticationMapping(method),
} : null);

export const findAuthenticationSettings = async (context: AuthContext) => await getSettingsFromDatabase(context) as unknown as BasicStoreSettings;

// The login methods held by the settings: none of them has a secret. The password policy is in the policies
export const exportAuthenticationSettings = async (context: AuthContext): Promise<Record<string, unknown>> => {
  const settings = await findAuthenticationSettings(context);
  return {
    local_auth: { enabled: settings.local_auth?.enabled ?? false, ...localAuthLockoutOf(settings) },
    cert_auth: exportMethod(settings.cert_auth, CERT_AUTH_FIELDS),
    headers_auth: exportMethod(settings.headers_auth, HEADERS_AUTH_FIELDS),
  };
};
